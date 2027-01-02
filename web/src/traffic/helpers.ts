import type { ApiSchemas } from '@/api/client'
import type { TrafficTrendPoint } from '@/charts/TrafficTrendChart.vue'

export type TrafficUnit = ApiSchemas['TrafficUnit']
export type TrafficBucket = ApiSchemas['TrafficBucket']
export type TrafficThresholdTier = ApiSchemas['TrafficThresholdTier']
export type BreakerLockStatus = ApiSchemas['BreakerLock']['status']
export type DestructionState = ApiSchemas['DestructionCountdown']['status']
export type TrafficActionMode = TrafficThresholdTier['action_mode']

export const HALF_ALLOWANCE_REGIONS: ReadonlySet<string> = new Set([
  'ap-south-1',
  'ap-southeast-2',
  'ap-southeast-3',
  'ap-southeast-5',
  'ap-east-1',
  'sa-east-1',
])

export const HALF_ALLOWANCE_REGION_LABELS: Record<string, string> = {
  'ap-south-1': '亚太（孟买）',
  'ap-southeast-2': '亚太（悉尼）',
  'ap-southeast-3': '亚太（雅加达）',
  'ap-southeast-5': '亚太（马来西亚）',
  'ap-east-1': '亚太（香港）',
  'sa-east-1': '南美（圣保罗）',
}

export function isHalfAllowanceRegion(region: string): boolean {
  return HALF_ALLOWANCE_REGIONS.has(region.trim().toLowerCase())
}

export function getRegionalAllowanceInfo(region: string): {
  isHalf: boolean
  badgeLabel: string
  badgeClass: string
  explanation: string
} {
  if (isHalfAllowanceRegion(region)) {
    const city = HALF_ALLOWANCE_REGION_LABELS[region] ?? region
    return {
      isHalf: true,
      badgeLabel: '50% 半额区域',
      badgeClass: 'cp-badge cp-badge-warning',
      explanation: `${city} (${region}) 属于 AWS Lightsail 50% 半额流量区域；GetBundles/GetInstances 返回值已折半，面板严禁二次乘以 0.5。`,
    }
  }
  return {
    isHalf: false,
    badgeLabel: '100% 全额区域',
    badgeClass: 'cp-badge cp-badge-primary',
    explanation: `${region} 属于 AWS Lightsail 100% 标准流量区域。`,
  }
}

export const UNIT_MULTIPLIERS: Record<TrafficUnit, number> = {
  B: 1,
  KB: 1_000,
  MB: 1_000 ** 2,
  GB: 1_000 ** 3,
  TB: 1_000 ** 4,
  KiB: 1024,
  MiB: 1024 ** 2,
  GiB: 1024 ** 3,
  TiB: 1024 ** 4,
}

export function unitToBytes(amount: number, unit: TrafficUnit): number | null {
  if (!Number.isFinite(amount) || amount <= 0) return null
  const mult = UNIT_MULTIPLIERS[unit]
  const bytes = Math.round(amount * mult)
  if (!Number.isSafeInteger(bytes) || bytes <= 0) return null
  return bytes
}

export function formatBytesDecimal(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '未知 / 未提供'
  const sign = bytes < 0 ? '-' : ''
  const abs = Math.abs(bytes)
  if (abs < 1000) return `${sign}${abs} B`
  if (abs < 1_000_000) return `${sign}${(abs / 1_000).toFixed(2)} KB`
  if (abs < 1_000_000_000) return `${sign}${(abs / 1_000_000).toFixed(2)} MB`
  if (abs < 1_000_000_000_000) return `${sign}${(abs / 1_000_000_000).toFixed(2)} GB`
  return `${sign}${(abs / 1_000_000_000_000).toFixed(3)} TB`
}

export function formatBytesBinary(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '未知'
  const sign = bytes < 0 ? '-' : ''
  const abs = Math.abs(bytes)
  if (abs < 1024) return `${sign}${abs} B`
  if (abs < 1024 ** 2) return `${sign}${(abs / 1024).toFixed(2)} KiB`
  if (abs < 1024 ** 3) return `${sign}${(abs / 1024 ** 2).toFixed(2)} MiB`
  if (abs < 1024 ** 4) return `${sign}${(abs / 1024 ** 3).toFixed(2)} GiB`
  return `${sign}${(abs / 1024 ** 4).toFixed(3)} TiB`
}

export function formatBytesDual(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '未知 / 未提供'
  return `${formatBytesDecimal(bytes)}（${formatBytesBinary(bytes)}）`
}

export function formatBpsPercent(bps: number | null | undefined): string {
  if (bps === null || bps === undefined || !Number.isFinite(bps)) return '—'
  return `${(bps / 100).toFixed(2)}%`
}

/**
 * Exact NET-03 wide-integer cross-multiplication:
 * used * 10000 >= (quota - reserve) * basisPoints
 */
export function isPercentTierBreached(
  usedBytes: number,
  quotaBytes: number,
  reserveBytes: number,
  basisPoints: number,
): boolean {
  if (quotaBytes <= 0 || reserveBytes < 0 || reserveBytes >= quotaBytes) return false
  if (basisPoints < 1 || basisPoints > 10_000) return false
  const lhs = BigInt(Math.max(0, Math.trunc(usedBytes))) * 10_000n
  const rhs = BigInt(Math.trunc(quotaBytes) - Math.trunc(reserveBytes)) * BigInt(Math.trunc(basisPoints))
  return lhs >= rhs
}

export function hasStopThenHigherDestroyTrap(tiers: readonly TrafficThresholdTier[]): boolean {
  const stopTiers = tiers.filter((t) => t.action_mode === 'stop')
  const directDestroyTiers = tiers.filter(
    (t) => t.action_mode === 'destroy_notify' || t.action_mode === 'snapshot_then_destroy',
  )
  for (const stopTier of stopTiers) {
    for (const destroyTier of directDestroyTiers) {
      if (destroyTier.tier_order > stopTier.tier_order) {
        return true
      }
      if (
        destroyTier.threshold_kind === stopTier.threshold_kind &&
        destroyTier.threshold_value >= stopTier.threshold_value
      ) {
        return true
      }
    }
  }
  return false
}

export function validateTiersAscending(tiers: readonly TrafficThresholdTier[]): string[] {
  const errors: string[] = []
  if (tiers.length === 0) {
    errors.push('至少需要配置 1 个策略分级阈值')
    return errors
  }
  let prevBps = 0
  let prevAbs = 0
  for (const tier of tiers) {
    if (!Number.isInteger(tier.threshold_value) || tier.threshold_value <= 0) {
      errors.push(`第 ${tier.tier_order} 级阈值必须为正整数`)
    }
    if (tier.reserve_bytes < 0) {
      errors.push(`第 ${tier.tier_order} 级预留缓冲字节数不能为负`)
    }
    if (tier.threshold_kind === 'percent_bps') {
      if (tier.threshold_value < 1 || tier.threshold_value > 10_000) {
        errors.push(`第 ${tier.tier_order} 级百分比基点必须在 1..10000 (0.01%..100.00%) 之间`)
      }
      if (tier.threshold_value <= prevBps) {
        errors.push(`第 ${tier.tier_order} 级百分比阈值必须严格高于前一级 (${formatBpsPercent(prevBps)})`)
      }
      prevBps = tier.threshold_value
    } else {
      if (tier.threshold_value <= prevAbs) {
        errors.push(`第 ${tier.tier_order} 级绝对阈值必须严格高于前一级 (${formatBytesDecimal(prevAbs)})`)
      }
      prevAbs = tier.threshold_value
    }
    if (
      tier.action_mode === 'stop_then_delay_destroy' &&
      (!tier.delay_after_stop_minutes || tier.delay_after_stop_minutes < 1)
    ) {
      errors.push(`第 ${tier.tier_order} 级「熔断停机后延迟销毁」必须设置大于 0 的等待分钟数`)
    }
  }
  return errors
}

export const ACTION_MODE_META: Record<
  TrafficActionMode,
  { label: string; icon: string; badgeClass: string; isDestroy: boolean }
> = {
  notify_only: {
    label: '仅通知告警',
    icon: '🔔',
    badgeClass: 'cp-badge cp-badge-primary',
    isDestroy: false,
  },
  stop: {
    label: '熔断停机并通知',
    icon: '⏸',
    badgeClass: 'cp-badge cp-badge-warning',
    isDestroy: false,
  },
  destroy_notify: {
    label: '自动销毁并通知',
    icon: '🗑',
    badgeClass: 'cp-badge cp-badge-danger',
    isDestroy: true,
  },
  snapshot_then_destroy: {
    label: '前置快照成功后销毁',
    icon: '📸',
    badgeClass: 'cp-badge cp-badge-danger',
    isDestroy: true,
  },
  stop_then_delay_destroy: {
    label: '熔断停机后延迟销毁',
    icon: '⏳',
    badgeClass: 'cp-badge cp-badge-danger',
    isDestroy: true,
  },
}

export const BREAKER_STATUS_META: Record<
  BreakerLockStatus,
  { label: string; icon: string; badgeClass: string; description: string }
> = {
  clear: {
    label: '正常 / 无锁 (clear)',
    icon: '✓',
    badgeClass: 'cp-badge cp-badge-success',
    description: '当前无流量熔断限制',
  },
  active: {
    label: '熔断锁定中 (active)',
    icon: '🔒',
    badgeClass: 'cp-badge cp-badge-danger',
    description: '已达熔断阈值并持久化锁定，禁止手动/定时/API/换 IP 启动',
  },
  re_stopping: {
    label: '外部开机回停中 (re_stopping)',
    icon: '⚠',
    badgeClass: 'cp-badge cp-badge-danger',
    description: '检测到外部开机，系统正在按熔断锁重新停机并告警',
  },
  controlled_start_pending: {
    label: '受控开机排队中 (controlled_start_pending)',
    icon: '⏱',
    badgeClass: 'cp-badge cp-badge-warning',
    description: '管理员已签发单次跨月受控开机许可，等待执行',
  },
  controlled_start_monitoring: {
    label: '受控开机 15m 观察中 (controlled_start_monitoring)',
    icon: '👁',
    badgeClass: 'cp-badge cp-badge-warning',
    description: '已受控开机，15 分钟内未获得新账期有效样本将自动回停',
  },
  released: {
    label: '已释放 (released)',
    icon: '🔓',
    badgeClass: 'cp-badge cp-badge-success',
    description: '已凭新账期有效样本或调高阈值后安全释放',
  },
}

export const DESTRUCTION_STATE_META: Record<
  DestructionState,
  {
    label: string
    icon: string
    badgeClass: string
    cancellable: boolean
    extendable: boolean
    irreversible: boolean
  }
> = {
  pending_pre_notice: {
    label: '待发送预告回执 (pending_pre_notice)',
    icon: '📨',
    badgeClass: 'cp-badge cp-badge-warning',
    cancellable: true,
    extendable: false,
    irreversible: false,
  },
  countdown_waiting: {
    label: '倒计时等待中 (countdown_waiting)',
    icon: '⏳',
    badgeClass: 'cp-badge cp-badge-warning',
    cancellable: true,
    extendable: true,
    irreversible: false,
  },
  pre_commit_verifying: {
    label: '提交前最终复核中 (pre_commit_verifying)',
    icon: '🔍',
    badgeClass: 'cp-badge cp-badge-warning',
    cancellable: true,
    extendable: false,
    irreversible: false,
  },
  snapshotting_prereq: {
    label: '前置快照创建中 (snapshotting_prereq)',
    icon: '📸',
    badgeClass: 'cp-badge cp-badge-warning',
    cancellable: true,
    extendable: false,
    irreversible: false,
  },
  committing: {
    label: '不可逆提交中 (committing)',
    icon: '🔥',
    badgeClass: 'cp-badge cp-badge-danger',
    cancellable: false,
    extendable: false,
    irreversible: true,
  },
  deleting_cloud: {
    label: '云端删机中 (deleting_cloud)',
    icon: '🗑',
    badgeClass: 'cp-badge cp-badge-danger',
    cancellable: false,
    extendable: false,
    irreversible: true,
  },
  cleaning_up_dependents: {
    label: '清理关联资源中 (cleaning_up_dependents)',
    icon: '🧹',
    badgeClass: 'cp-badge cp-badge-primary',
    cancellable: false,
    extendable: false,
    irreversible: true,
  },
  completed: {
    label: '已完成销毁 (completed)',
    icon: '✓',
    badgeClass: 'cp-badge',
    cancellable: false,
    extendable: false,
    irreversible: true,
  },
  cancelled: {
    label: '已原子取消 (cancelled)',
    icon: '🛡',
    badgeClass: 'cp-badge cp-badge-success',
    cancellable: false,
    extendable: false,
    irreversible: false,
  },
  snapshot_failed_aborted: {
    label: '快照失败已中止 (snapshot_failed_aborted)',
    icon: '⛔',
    badgeClass: 'cp-badge cp-badge-warning',
    cancellable: false,
    extendable: false,
    irreversible: false,
  },
  waiting_manual_verification: {
    label: '待人工核验 (waiting_manual_verification)',
    icon: '⚠',
    badgeClass: 'cp-badge cp-badge-warning',
    cancellable: true,
    extendable: false,
    irreversible: false,
  },
  unknown_outcome_reconciling: {
    label: '结果未知只读对账中 (unknown_outcome_reconciling)',
    icon: '❓',
    badgeClass: 'cp-badge cp-badge-danger',
    cancellable: false,
    extendable: false,
    irreversible: true,
  },
}

export const BUCKET_STATUS_META: Record<
  TrafficBucket['status'],
  { label: string; badgeClass: string }
> = {
  valid: { label: '有效完整', badgeClass: 'cp-badge cp-badge-success' },
  delayed: { label: '延迟修正窗口', badgeClass: 'cp-badge cp-badge-primary' },
  partial: { label: '单向部分数据', badgeClass: 'cp-badge cp-badge-warning' },
  missing: { label: '数据缺失(断线)', badgeClass: 'cp-badge cp-badge-danger' },
  negative_anomaly: { label: '负数异常(隔离)', badgeClass: 'cp-badge cp-badge-danger' },
  stale: { label: '数据过期(>15m)', badgeClass: 'cp-badge cp-badge-warning' },
  pending_verification: { label: '待核验桶', badgeClass: 'cp-badge cp-badge-warning' },
  unverified_split: { label: '跨边界未拆分', badgeClass: 'cp-badge cp-badge-warning' },
}

export const COMPLETENESS_META: Record<
  'complete' | 'partial' | 'estimated' | 'missing' | 'incomplete',
  { label: string; badgeClass: string }
> = {
  complete: { label: '账期完整', badgeClass: 'cp-badge cp-badge-success' },
  partial: { label: '部分样本', badgeClass: 'cp-badge cp-badge-warning' },
  estimated: { label: '估算口径(禁自动销毁)', badgeClass: 'cp-badge cp-badge-warning' },
  incomplete: { label: '账本不完整(禁自动销毁)', badgeClass: 'cp-badge cp-badge-danger' },
  missing: { label: '指标缺失', badgeClass: 'cp-badge cp-badge-danger' },
}

export const QUOTA_SOURCE_META: Record<
  ApiSchemas['InstanceTrafficSummary']['quota_source'],
  string
> = {
  aws_bundle_verified: 'AWS GetBundles/GetInstances 已校验区域额度',
  upstream_fallback: '上游静态套餐基准表（带版本回退）',
  user_override: '面板自定义控制预算覆盖（AWS 共享池仍按实际套餐计算）',
  unknown: '套餐额度未知（仅展示字节数，暂停百分比自动策略）',
}

export const LEDGER_EVENT_META: Record<
  ApiSchemas['SharedPoolLedgerEvent']['event_type'],
  { label: string; badgeClass: string }
> = {
  create: { label: '创建实例', badgeClass: 'cp-badge cp-badge-success' },
  delete: { label: '删除实例（保留用量）', badgeClass: 'cp-badge cp-badge-danger' },
  resize: { label: '升降配/IP切换', badgeClass: 'cp-badge cp-badge-primary' },
  migrate: { label: '跨区/账号迁移', badgeClass: 'cp-badge cp-badge-warning' },
  unmonitor: { label: '移除监控（保留用量）', badgeClass: 'cp-badge' },
  reclaim: { label: '重新接管/认领', badgeClass: 'cp-badge cp-badge-primary' },
  bucket_reconcile: { label: '待核验桶对账', badgeClass: 'cp-badge cp-badge-warning' },
}

export const TRIGGER_PATH_LABELS: Record<
  ApiSchemas['DestructionCountdown']['trigger_path'],
  string
> = {
  traffic_threshold: '流量阈值触发',
  post_stop_delay: '熔断停机后延迟触发',
  pure_expiry: '实例到期策略触发',
}

export function formatUtcDateTime(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}

export function formatLocalDateTime(
  iso: string | null | undefined,
  timezone?: string | null,
): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  try {
    const fmt = new Intl.DateTimeFormat('zh-CN', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
      ...(timezone ? { timeZone: timezone } : {}),
    })
    return `${fmt.format(d)}${timezone ? ` (${timezone})` : ' (本地)'}`
  } catch {
    return d.toLocaleString('zh-CN', { hour12: false })
  }
}

export function formatHalfOpenBucketRange(startIso: string, endIso: string): string {
  const startStr = formatUtcDateTime(startIso).replace(' UTC', '')
  const endStr = formatUtcDateTime(endIso).replace(' UTC', '')
  return `[${startStr}, ${endStr}) UTC`
}

export function safeQuotaPercent(
  usedBytes: number | null | undefined,
  quotaBytes: number | null | undefined,
): { percentText: string; barWidth: number; isExceeded: boolean } | null {
  if (
    quotaBytes === null ||
    quotaBytes === undefined ||
    !Number.isFinite(quotaBytes) ||
    quotaBytes <= 0
  ) {
    return null
  }
  if (usedBytes === null || usedBytes === undefined || !Number.isFinite(usedBytes)) {
    return null
  }
  const pct = Math.max(0, (usedBytes / quotaBytes) * 100)
  return {
    percentText: `${pct.toFixed(1)}%`,
    barWidth: Math.min(100, pct),
    isExceeded: usedBytes > quotaBytes,
  }
}

export function mapTrafficBucketsToTrendPoints(
  buckets: readonly TrafficBucket[],
  options?: { includeForecast?: boolean; forecastSteps?: number },
): TrafficTrendPoint[] {
  const sorted = [...buckets].sort((a, b) => a.bucket_start.localeCompare(b.bucket_start))
  const points: TrafficTrendPoint[] = sorted.map((b) => {
    const isGap = b.status === 'missing' || b.status === 'negative_anomaly'
    const rawIn =
      !isGap && typeof b.network_in_bytes === 'number' && Number.isFinite(b.network_in_bytes)
        ? b.network_in_bytes
        : null
    const rawOut =
      !isGap && typeof b.network_out_bytes === 'number' && Number.isFinite(b.network_out_bytes)
        ? b.network_out_bytes
        : null
    const rawTotal =
      !isGap && typeof b.total_bytes === 'number' && Number.isFinite(b.total_bytes)
        ? b.total_bytes
        : null

    const isLegacyTotalOnly = rawIn === null && rawOut === null && rawTotal !== null
    const startUtc = formatUtcDateTime(b.bucket_start).replace(' UTC', '')
    const shortLabel = b.granularity_seconds >= 86400 ? startUtc.slice(0, 10) : startUtc.slice(5, 16)

    return {
      label: shortLabel,
      timestamp: formatHalfOpenBucketRange(b.bucket_start, b.bucket_end),
      bytesIn: rawIn,
      bytesOut: rawOut,
      totalBytes: rawTotal,
      isForecast: false,
      qualityLabel: BUCKET_STATUS_META[b.status]?.label ?? b.status,
      isLegacyTotalOnly,
    }
  })

  if (options?.includeForecast && sorted.length > 0) {
    const validTotals = points
      .map((p) => {
        if (typeof p.totalBytes === 'number' && p.totalBytes >= 0) return p.totalBytes
        if (typeof p.bytesIn === 'number' && typeof p.bytesOut === 'number') {
          return Math.max(0, p.bytesIn + p.bytesOut)
        }
        return null
      })
      .filter((v): v is number => v !== null)

    if (validTotals.length > 0) {
      const avg = Math.round(validTotals.reduce((acc, n) => acc + n, 0) / validTotals.length)
      const lastBucket = sorted[sorted.length - 1]!
      const lastEndMs = Date.parse(lastBucket.bucket_end)
      const stepMs = Math.max(60_000, (lastBucket.granularity_seconds || 3600) * 1000)
      const steps = Math.max(1, options.forecastSteps ?? 4)
      for (let i = 1; i <= steps; i++) {
        const startMs = Number.isFinite(lastEndMs) ? lastEndMs + (i - 1) * stepMs : NaN
        const endMs = Number.isFinite(startMs) ? startMs + stepMs : NaN
        const startIso = Number.isFinite(startMs) ? new Date(startMs).toISOString() : ''
        const endIso = Number.isFinite(endMs) ? new Date(endMs).toISOString() : ''
        const shortLabel = startIso
          ? `${startIso.replace('T', ' ').slice(5, 16)} (预测)`
          : `+${i} (预测)`
        points.push({
          label: shortLabel,
          timestamp:
            startIso && endIso
              ? `${formatHalfOpenBucketRange(startIso, endIso)} · 预测`
              : `预测 +${i}`,
          bytesIn: null,
          bytesOut: null,
          totalBytes: avg,
          isForecast: true,
          qualityLabel: '趋势预测',
        })
      }
    }
  }

  return points
}

export function currentUtcMonth(now = new Date()): string {
  const y = now.getUTCFullYear()
  const m = String(now.getUTCMonth() + 1).padStart(2, '0')
  return `${y}-${m}`
}

export function formatRemainingCountdown(
  executeAfterIso: string,
  nowMs = Date.now(),
): { text: string; remainingMs: number; isUrgent: boolean; isExpired: boolean } {
  const target = Date.parse(executeAfterIso)
  if (!Number.isFinite(target)) {
    return { text: '时间未知', remainingMs: 0, isUrgent: false, isExpired: false }
  }
  const diff = target - nowMs
  if (diff <= 0) {
    return { text: '00:00:00（已到执行窗口）', remainingMs: 0, isUrgent: true, isExpired: true }
  }
  const totalSec = Math.floor(diff / 1000)
  const days = Math.floor(totalSec / 86400)
  const hours = Math.floor((totalSec % 86400) / 3600)
  const mins = Math.floor((totalSec % 3600) / 60)
  const secs = totalSec % 60
  const hms = `${String(hours).padStart(2, '0')}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`
  const text = days > 0 ? `${days}天 ${hms}` : hms
  return {
    text,
    remainingMs: diff,
    isUrgent: diff <= 5 * 60 * 1000,
    isExpired: false,
  }
}

function canonicalizeParams(value: unknown): string {
  if (value === null || value === undefined) return 'null'
  if (typeof value === 'boolean' || typeof value === 'number') return JSON.stringify(value)
  if (typeof value === 'string') return JSON.stringify(value)
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeParams(item)).join(',')}]`
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalizeParams(v)}`).join(',')}}`
  }
  return 'null'
}

export async function canonicalParamsDigest(params: unknown): Promise<string> {
  const canonical = canonicalizeParams(params)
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