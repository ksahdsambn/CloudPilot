import type { ApiSchemas } from '@/api/client'

export type InstanceLike = ApiSchemas['InstanceSummary'] | ApiSchemas['InstanceDetail']
export type InstanceState = ApiSchemas['InstanceSummary']['state']
export type LockType = ApiSchemas['InstanceSummary']['active_lock_types'][number]
export type SemanticTone = 'success' | 'neutral' | 'warning' | 'danger' | 'primary'

export interface AddressEntry {
  kind: 'public_ipv4' | 'private_ipv4' | 'ipv6'
  tag: string
  value: string
}

export interface InstanceAddressInfo {
  primary: string | null
  label: string
  isPrivate: boolean
  isIpv6: boolean
  allAddresses: AddressEntry[]
}

export interface InstanceStateMeta {
  label: string
  tone: SemanticTone
  dotColor: string
}

export interface PrimaryLockBadge {
  lockType: LockType
  label: string
  shortLabel: string
  icon: 'clock' | 'lock' | 'warning' | 'shield'
  tone: SemanticTone
  extraLockCount: number
}

export interface ResolvedInstanceSpecs {
  cpuLabel: string
  ramLabel: string
  diskLabel: string
  source: 'detail' | 'catalog' | 'missing'
  bundleName: string
}

export interface TrafficProgressInfo {
  usedBytes: number | null
  quotaBytes: number | null
  usedLabel: string
  quotaLabel: string
  percent: number | null
  rawPercent: number | null
  barTone: 'green' | 'purple' | 'warning'
  isUnlimited: boolean
}

const REGION_SHORT_LABELS: Record<string, string> = {
  'ap-northeast-1': '东京',
  'ap-southeast-1': '新加坡',
  'ap-northeast-2': '首尔',
  'ap-south-1': '孟买',
  'ap-southeast-2': '悉尼',
  'us-east-1': '弗吉尼亚',
  'us-east-2': '俄亥俄',
  'us-west-2': '俄勒冈',
  'eu-west-1': '爱尔兰',
  'eu-west-2': '伦敦',
  'eu-central-1': '法兰克福',
  'ca-central-1': '蒙特利尔',
}

export function formatTrafficBinary(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) {
    return '—'
  }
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
  if (idx === 0) {
    return `${sign}${Math.round(val)} ${unit}`
  }
  const formatted = Number.isInteger(val)
    ? String(val)
    : val >= 100
      ? val.toFixed(0)
      : val >= 10
        ? Number(val.toFixed(1)).toString()
        : Number(val.toFixed(2)).toString()
  return `${sign}${formatted} ${unit}`
}

export function getInstanceDisplayName(
  inst: Pick<ApiSchemas['InstanceSummary'], 'alias' | 'cloud_name'>,
): string {
  const alias = inst.alias?.trim()
  return alias || inst.cloud_name
}

export function getInstanceRegionLabel(region: string): string {
  return REGION_SHORT_LABELS[region] || region
}

export function getInstanceAddressInfo(
  inst: Pick<ApiSchemas['InstanceSummary'], 'public_ipv4' | 'private_ipv4' | 'ipv6_addresses'>,
): InstanceAddressInfo {
  const allAddresses: AddressEntry[] = []
  const pub = inst.public_ipv4?.trim()
  const priv = inst.private_ipv4?.trim()
  const ipv6List = (inst.ipv6_addresses ?? []).map((ip) => ip.trim()).filter(Boolean)

  if (pub) {
    allAddresses.push({ kind: 'public_ipv4', tag: '公网', value: pub })
  }
  if (priv) {
    allAddresses.push({ kind: 'private_ipv4', tag: '私网', value: priv })
  }
  for (const v6 of ipv6List) {
    allAddresses.push({ kind: 'ipv6', tag: 'IPv6', value: v6 })
  }

  if (pub) {
    return {
      primary: pub,
      label: pub,
      isPrivate: false,
      isIpv6: false,
      allAddresses,
    }
  }
  if (priv) {
    return {
      primary: priv,
      label: `私网 ${priv}`,
      isPrivate: true,
      isIpv6: false,
      allAddresses,
    }
  }
  const firstV6 = ipv6List[0]
  if (firstV6) {
    return {
      primary: firstV6,
      label: `IPv6 ${firstV6}`,
      isPrivate: false,
      isIpv6: true,
      allAddresses,
    }
  }
  return {
    primary: null,
    label: '暂无地址',
    isPrivate: false,
    isIpv6: false,
    allAddresses,
  }
}

export function getInstanceStateMeta(state: InstanceState): InstanceStateMeta {
  switch (state) {
    case 'running':
      return { label: '运行中', tone: 'success', dotColor: '#00AE42' }
    case 'stopped':
      return { label: '已停机', tone: 'neutral', dotColor: '#7C8595' }
    case 'pending':
      return { label: '启动中', tone: 'warning', dotColor: '#FF9900' }
    case 'stopping':
      return { label: '停止中', tone: 'warning', dotColor: '#FF9900' }
    case 'rebooting':
      return { label: '重启中', tone: 'warning', dotColor: '#FF9900' }
    case 'deleting':
      return { label: '删除中', tone: 'danger', dotColor: '#B4232E' }
    case 'deleted':
      return { label: '已删除', tone: 'danger', dotColor: '#B4232E' }
    case 'unmonitored':
      return { label: '已移除监控', tone: 'warning', dotColor: '#FF9900' }
    case 'unknown':
    default:
      return { label: '未知', tone: 'neutral', dotColor: '#7C8595' }
  }
}

const LOCK_PRIORITY: readonly LockType[] = [
  'deletion_countdown',
  'breaker',
  'maintenance',
  'manual_stop',
  'protection',
]

export function getPrimaryLockBadge(
  activeLockTypes: readonly LockType[] | null | undefined,
): PrimaryLockBadge | null {
  if (!activeLockTypes || activeLockTypes.length === 0) return null
  const unique = Array.from(new Set(activeLockTypes))
  const chosen = LOCK_PRIORITY.find((t) => unique.includes(t)) ?? unique[0]
  if (!chosen) return null
  const extraLockCount = Math.max(0, unique.length - 1)

  switch (chosen) {
    case 'deletion_countdown':
      return {
        lockType: chosen,
        label: '待销毁倒计时',
        shortLabel: '待销毁',
        icon: 'clock',
        tone: 'danger',
        extraLockCount,
      }
    case 'breaker':
      return {
        lockType: chosen,
        label: '流量熔断锁',
        shortLabel: '熔断',
        icon: 'lock',
        tone: 'warning',
        extraLockCount,
      }
    case 'maintenance':
      return {
        lockType: chosen,
        label: '维护锁',
        shortLabel: '维护',
        icon: 'warning',
        tone: 'warning',
        extraLockCount,
      }
    case 'manual_stop':
      return {
        lockType: chosen,
        label: '人工停机锁',
        shortLabel: '停机锁',
        icon: 'lock',
        tone: 'neutral',
        extraLockCount,
      }
    case 'protection':
      return {
        lockType: chosen,
        label: '销毁保护',
        shortLabel: '保护',
        icon: 'shield',
        tone: 'primary',
        extraLockCount,
      }
  }
}

export function resolveInstanceSpecs(
  inst: InstanceLike,
  bundle?: ApiSchemas['BundleCatalogItem'] | null,
): ResolvedInstanceSpecs {
  if ('cpu_count' in inst && typeof inst.cpu_count === 'number') {
    return {
      cpuLabel: `${inst.cpu_count} vCPU`,
      ramLabel: `${inst.ram_size_gb} GB`,
      diskLabel: `${inst.disk_size_gb} GB`,
      source: 'detail',
      bundleName: bundle?.name || inst.bundle_id,
    }
  }
  if (bundle) {
    return {
      cpuLabel: `${bundle.cpu_count} vCPU`,
      ramLabel: `${bundle.ram_size_gb} GB`,
      diskLabel: `${bundle.disk_size_gb} GB`,
      source: 'catalog',
      bundleName: bundle.name,
    }
  }
  return {
    cpuLabel: '—',
    ramLabel: '—',
    diskLabel: '—',
    source: 'missing',
    bundleName: inst.bundle_id,
  }
}

export function getTrafficProgress(
  inst: Pick<
    ApiSchemas['InstanceSummary'],
    'traffic_used_bytes' | 'traffic_quota_bytes' | 'state' | 'active_lock_types'
  >,
  explicitWarning = false,
): TrafficProgressInfo {
  const usedBytes =
    typeof inst.traffic_used_bytes === 'number' && Number.isFinite(inst.traffic_used_bytes)
      ? inst.traffic_used_bytes
      : null
  const quotaBytes =
    typeof inst.traffic_quota_bytes === 'number' && Number.isFinite(inst.traffic_quota_bytes)
      ? inst.traffic_quota_bytes
      : null

  const hasValidQuota = quotaBytes !== null && quotaBytes > 0
  const isUnlimited = inst.traffic_quota_bytes === null || inst.traffic_quota_bytes === undefined

  let rawPercent: number | null = null
  let percent: number | null = null
  if (hasValidQuota && usedBytes !== null) {
    rawPercent = Math.round((usedBytes / quotaBytes) * 100)
    percent = Math.min(100, Math.max(0, rawPercent))
  }

  const hasBreaker = inst.active_lock_types?.includes('breaker') ?? false
  const barTone: TrafficProgressInfo['barTone'] =
    explicitWarning || hasBreaker
      ? 'warning'
      : inst.state === 'stopped'
        ? 'purple'
        : 'green'

  return {
    usedBytes,
    quotaBytes,
    usedLabel: formatTrafficBinary(usedBytes),
    quotaLabel: hasValidQuota
      ? formatTrafficBinary(quotaBytes)
      : isUnlimited
        ? '无上限'
        : '0 B',
    percent,
    rawPercent,
    barTone,
    isUnlimited,
  }
}
