<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, generateIdempotencyKey, type ApiSchemas } from '@/api/client'
import { automationApi } from '@/automation/api'
import TrafficTrendChart, { type TrafficTrendPoint } from '@/charts/TrafficTrendChart.vue'
import CpIcon from '@/components/CpIcon.vue'
import OsIcon from '@/components/OsIcon.vue'
import { consoleApi } from '@/console/api'
import { announceStatus, markDataFresh, subscribeSseEvents, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal, { type ConfirmDangerPayload } from '@/shell/ConfirmDangerModal.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import { trafficApi } from '@/traffic/api'
import ComputeModal from '../components/ComputeModal.vue'
import InstanceConnectDrawer from '../components/InstanceConnectDrawer.vue'
import {
  getInstanceAddressInfo,
  getInstanceDisplayName,
  getInstanceRegionLabel,
  getInstanceStateMeta,
  getTrafficProgress,
} from '../components/instanceCard'
import { acquireComputeConfirmationToken, computeApi } from '../api'
import {
  copyToClipboard,
  countdownStatusMeta,
  formatBytes,
  formatCompactDateTime,
  formatTagsInput,
  formatUtcDateTime,
  isValidCidrList,
  jobStatusMeta,
  lockTypeMeta,
  mapBucketsToTrendPoints,
  parseTagsInput,
  snapshotStateMeta,
} from '../helpers'
import '../compute.css'

type DetailTabKey = 'overview' | 'monitor' | 'firewall' | 'storage' | 'automation' | 'logs'

const DETAIL_TABS: readonly { key: DetailTabKey; label: string; testId: string }[] = [
  { key: 'overview', label: '概览', testId: 'tab-overview' },
  { key: 'monitor', label: '监控', testId: 'tab-monitor' },
  { key: 'firewall', label: '网络与防火墙', testId: 'tab-firewall' },
  { key: 'storage', label: '快照', testId: 'tab-storage' },
  { key: 'automation', label: '自动化', testId: 'tab-automation' },
  { key: 'logs', label: '操作记录', testId: 'tab-logs' },
]

const route = useRoute()
const auth = useAuthStore()
const isReadonly = computed(() => auth.isReadonly.value)
const canWrite = computed(() => auth.canAccess(['super_admin', 'member']))
const instanceId = computed(() => String(route.params.id || ''))

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const updatedAt = ref<string | null>(null)

const instance = ref<ApiSchemas['InstanceDetail'] | null>(null)
const myQuota = ref<ApiSchemas['UserQuota'] | null>(null)
const blueprints = ref<ApiSchemas['BlueprintCatalogItem'][]>([])
const ipHistory = ref<ApiSchemas['IpHistoryItem'][]>([])
const firewallState = ref<ApiSchemas['InstanceFirewallState'] | null>(null)
const firewallTemplates = ref<ApiSchemas['FirewallTemplate'][]>([])
const snapshots = ref<ApiSchemas['SnapshotItem'][]>([])
const disks = ref<ApiSchemas['DiskItem'][]>([])
const trafficSummary = ref<ApiSchemas['InstanceTrafficSummary'] | null>(null)
const breakerLocks = ref<ApiSchemas['BreakerLock'][]>([])
const countdowns = ref<ApiSchemas['DestructionCountdown'][]>([])
const dnsBindings = ref<ApiSchemas['DnsBinding'][]>([])
const trafficRules = ref<ApiSchemas['TrafficRule'][]>([])
const schedules = ref<ApiSchemas['ScheduleRule'][]>([])
const snapshotPolicies = ref<ApiSchemas['SnapshotPolicy'][]>([])
const ipRotationPolicies = ref<ApiSchemas['IpRotationPolicy'][]>([])
const maintenanceLocks = ref<ApiSchemas['MaintenanceLock'][]>([])
const targetJobs = ref<ApiSchemas['JobSummary'][]>([])
const auditLogs = ref<ApiSchemas['AuditLogItem'][]>([])

// Traffic chart state (Overview + Monitor tab)
const chartRange = ref<'24h' | '7d' | '30d'>('7d')
const chartGranularity = ref<'300s' | 'hourly' | 'daily'>('daily')
const trafficPoints = ref<TrafficTrendPoint[]>([])
const chartLoading = ref(false)
const chartError = ref<string | null>(null)

// Tabs & info card toggles
const activeTab = ref<DetailTabKey>('overview')
const tabBtnRefs = ref<Record<string, HTMLButtonElement | null>>({})
const showExtendedInfo = ref(false)
const copiedField = ref<string | null>(null)
const copyFallbackNotice = ref('')
let copyTimer: ReturnType<typeof setTimeout> | null = null

// More actions dropdown
const moreOpen = ref(false)
const moreWrapRef = ref<HTMLElement | null>(null)

// Connect Drawer (SSH / RDP) — sensitive access fetched on demand only, cleared on close/unmount
const connectOpen = ref(false)
const accessDetails = ref<ApiSchemas['InstanceAccessDetails'] | null>(null)
const loadingAccess = ref(false)
const revealedRdp = ref<ApiSchemas['RevealRdpPasswordResponse'] | null>(null)
const revealBusy = ref(false)

// Metadata editor
const editMetaOpen = ref(false)
const editMetaForm = reactive({
  alias: '',
  tagsInput: '',
})
const metaBusy = ref(false)

// Firewall editor
const editableRules = ref<ApiSchemas['FirewallRule'][]>([])
const preserveUnselected = ref(true)
const selectedFwTemplateId = ref('')
const firewallBusy = ref(false)
const newRule = reactive({
  protocol: 'tcp' as ApiSchemas['FirewallRule']['protocol'],
  from_port: 443,
  to_port: 443,
  cidrs: '0.0.0.0/0',
  ipv6_cidrs: '',
})

// Quick Snapshot modal
const snapModalOpen = ref(false)
const snapName = ref('')
const snapBusy = ref(false)

// Apply Policy modal
const policyModalOpen = ref(false)
const selectedPolicyId = ref('')

// Extend countdown modal
const extendModalOpen = ref(false)
const extendTarget = ref<ApiSchemas['DestructionCountdown'] | null>(null)
const extendMinutes = ref(60)
const extendReason = ref('')
const extendBusy = ref(false)

// Danger confirm modal (unmonitor vs destroy vs unlock vs auto-destroy)
const dangerOpen = ref(false)
const dangerMode = ref<'remove_monitoring' | 'destroy' | 'high_risk'>('remove_monitoring')
const dangerActionKind = ref<
  'remove_monitoring' | 'destroy' | 'unlock_protection' | 'enable_auto_destroy'
>('remove_monitoring')
const dangerBusy = ref(false)

let unsubSse: (() => void) | null = null
let detailLoadSeq = 0
let trafficLoadSeq = 0
let accessLoadSeq = 0

const displayName = computed(() =>
  instance.value ? getInstanceDisplayName(instance.value) : '服务器详情',
)

const stateMeta = computed(() =>
  instance.value ? getInstanceStateMeta(instance.value.state) : null,
)

const addressInfo = computed(() =>
  instance.value ? getInstanceAddressInfo(instance.value) : null,
)

const osDisplayName = computed(() => {
  if (!instance.value) return '—'
  const bp = blueprints.value.find((b) => b.blueprint_id === instance.value?.blueprint_id)
  if (bp?.name) return bp.name
  return instance.value.blueprint_id || (instance.value.platform === 'windows' ? 'Windows' : 'Linux')
})

const trafficProgress = computed(() => {
  if (!instance.value) return null
  return getTrafficProgress(instance.value)
})

const instanceBreakers = computed(() =>
  breakerLocks.value.filter(
    (b) => b.instance_id === instanceId.value && b.status !== 'clear' && b.status !== 'released',
  ),
)

const instanceCountdowns = computed(() =>
  countdowns.value.filter((c) => c.instance_id === instanceId.value),
)

const activeCountdowns = computed(() =>
  instanceCountdowns.value.filter((c) => c.status !== 'cancelled' && c.status !== 'completed'),
)

const instanceSnapshots = computed(() =>
  snapshots.value.filter((s) => s.source_instance_id === instanceId.value),
)

const instanceDisks = computed(() =>
  disks.value.filter((d) => d.attached_instance_id === instanceId.value),
)

const instanceDnsBindings = computed(() =>
  dnsBindings.value.filter((b) => b.instance_id === instanceId.value),
)

const instanceSnapshotPolicies = computed(() =>
  snapshotPolicies.value.filter((p) => p.instance_id === instanceId.value),
)

const instanceSchedules = computed(() =>
  schedules.value.filter((s) => (s.target_instance_ids ?? []).includes(instanceId.value)),
)

const instanceMaintenanceLocks = computed(() =>
  maintenanceLocks.value.filter((m) => m.instance_id === instanceId.value),
)

const instanceTrafficRules = computed(() =>
  trafficRules.value.filter(
    (r) => r.scope_type === 'instance' && r.scope_id === instanceId.value,
  ),
)

const combinedJobs = computed(() => {
  const byId = new Map<string, ApiSchemas['JobSummary']>()
  for (const j of instance.value?.recent_jobs ?? []) {
    byId.set(j.id, j)
  }
  for (const j of targetJobs.value) {
    if (!byId.has(j.id)) byId.set(j.id, j)
  }
  return Array.from(byId.values()).sort((a, b) => b.updated_at.localeCompare(a.updated_at))
})

const topThreeJobs = computed(() => combinedJobs.value.slice(0, 3))

const allowDestroy = computed(() => {
  if (myQuota.value && myQuota.value.allow_destroy === false) return false
  return true
})

const startDisabled = computed(
  () =>
    isReadonly.value ||
    Boolean(instance.value?.active_lock_types.includes('breaker')) ||
    instanceBreakers.value.length > 0,
)

const rotateIpDisabled = computed(
  () =>
    isReadonly.value ||
    Boolean(instance.value?.is_static_ip) ||
    instance.value?.ip_address_type === 'ipv6',
)

function jobLabel(jobType: string): string {
  const map: Record<string, string> = {
    'instance.create': '创建实例',
    create_instance: '创建实例',
    'instance.start': '开机',
    start_instance: '开机',
    start: '开机',
    'instance.stop': '关机',
    stop_instance: '关机',
    stop: '关机',
    'instance.reboot': '重启实例',
    reboot_instance: '重启实例',
    reboot: '重启实例',
    'instance.refresh': '刷新状态',
    refresh_instance: '刷新状态',
    'instance.rotate_ip': '更换公网 IP',
    rotate_ip: '更换公网 IP',
    'instance.destroy': '销毁实例',
    destroy_instance: '销毁实例',
    destroy: '销毁实例',
    remove_monitoring: '移除监控',
    unmonitor_instance: '移除监控',
    'snapshot.create': '创建快照',
    create_snapshot: '创建快照',
    snapshot: '创建快照',
    delete_snapshot: '删除快照',
    'firewall.update': '更新防火墙',
    firewall_update: '更新防火墙',
    'dns.sync': '同步 DNS',
    dns_sync: '同步 DNS',
    traffic_collect_checkpoint: '流量采样采集',
    account_sync: '云账号同步',
    cost_refresh: '费用账单刷新',
  }
  return map[jobType] || jobType
}

async function copyField(value: string | null | undefined, fieldKey: string, label: string) {
  if (!value) return
  copyFallbackNotice.value = ''
  const ok = await copyToClipboard(value, label)
  if (ok) {
    copiedField.value = fieldKey
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      copiedField.value = null
    }, 1500)
  } else {
    copiedField.value = null
    copyFallbackNotice.value = `浏览器未授予剪贴板写入权限，请手动选中${label}「${value}」进行复制。`
    announceStatus(copyFallbackNotice.value, 'assertive')
  }
}

async function loadTrafficBuckets() {
  const targetInstanceId = instanceId.value
  if (!targetInstanceId) return
  const seq = ++trafficLoadSeq
  chartLoading.value = true
  chartError.value = null
  try {
    const now = Date.now()
    const rangeMs =
      chartRange.value === '24h'
        ? 24 * 3600 * 1000
        : chartRange.value === '30d'
          ? 30 * 24 * 3600 * 1000
          : 7 * 24 * 3600 * 1000
    const granularity =
      activeTab.value === 'monitor'
        ? chartGranularity.value
        : chartRange.value === '24h'
          ? 'hourly'
          : 'daily'

    const res = await trafficApi.getInstanceTrafficBuckets(targetInstanceId, {
      granularity,
      start: new Date(now - rangeMs).toISOString(),
      end: new Date(now).toISOString(),
      limit: 120,
      sort_by: 'bucket_start',
      sort_dir: 'asc',
    })
    if (seq !== trafficLoadSeq || targetInstanceId !== instanceId.value) return
    trafficPoints.value = mapBucketsToTrendPoints(res.items ?? [])
  } catch (err) {
    if (seq !== trafficLoadSeq || targetInstanceId !== instanceId.value) return
    chartError.value = err instanceof ApiError ? err.message : '加载流量趋势失败'
  } finally {
    if (seq === trafficLoadSeq) {
      chartLoading.value = false
    }
  }
}

async function loadAll(isManualRefresh = false) {
  const targetInstanceId = instanceId.value
  if (!targetInstanceId) return
  const seq = ++detailLoadSeq
  if (isManualRefresh) refreshing.value = true
  else loading.value = true
  localError.value = null
  try {
    const inst = await computeApi.getInstance(targetInstanceId)
    if (seq !== detailLoadSeq || targetInstanceId !== instanceId.value) return
    instance.value = inst
    editMetaForm.alias = inst.alias
    editMetaForm.tagsInput = formatTagsInput(inst.tags)

    const [
      quotaRes,
      bpRes,
      ipRes,
      fwRes,
      fwTplRes,
      snapRes,
      diskRes,
      trafRes,
      brkRes,
      cdRes,
      dnsRes,
      ruleRes,
      schedRes,
      snapPolRes,
      rotPolRes,
      maintRes,
      jobsRes,
      auditRes,
    ] = await Promise.all([
      computeApi.getMyQuotas().catch(() => null),
      computeApi.listBlueprints().catch(() => []),
      computeApi.getInstanceIpHistory(targetInstanceId, { limit: 50 }).catch(() => ({ items: [] })),
      computeApi.getInstanceFirewall(targetInstanceId).catch(() => null),
      computeApi.listFirewallTemplates({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listSnapshots({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listDisks({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.getInstanceTraffic(targetInstanceId).catch(() => null),
      computeApi.listBreakerLocks({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listDestructionCountdowns({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listDnsBindings({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listTrafficRules({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listSchedules({ limit: 100 }).catch(() => ({ items: [] })),
      automationApi.listSnapshotPolicies({ limit: 100 }).catch(() => ({ items: [] })),
      automationApi.listIpRotationPolicies({ limit: 100 }).catch(() => ({ items: [] })),
      automationApi.listMaintenanceLocks({ limit: 100 }).catch(() => ({ items: [] })),
      automationApi.listJobs({ limit: 20, target_id: targetInstanceId }).catch(() => ({ items: [] })),
      consoleApi.listAuditLogs({ limit: 20, resource_id: targetInstanceId }).catch(() => ({ items: [] })),
    ])

    if (seq !== detailLoadSeq || targetInstanceId !== instanceId.value) return

    myQuota.value = quotaRes
    blueprints.value = bpRes
    ipHistory.value = ipRes.items
    firewallState.value = fwRes
    editableRules.value = fwRes ? JSON.parse(JSON.stringify(fwRes.rules)) : []
    firewallTemplates.value = fwTplRes.items
    snapshots.value = snapRes.items
    disks.value = diskRes.items
    trafficSummary.value = trafRes
    breakerLocks.value = brkRes.items
    countdowns.value = cdRes.items
    dnsBindings.value = dnsRes.items
    trafficRules.value = ruleRes.items
    schedules.value = schedRes.items
    snapshotPolicies.value = snapPolRes.items
    ipRotationPolicies.value = rotPolRes.items
    maintenanceLocks.value = maintRes.items
    targetJobs.value = jobsRes.items
    auditLogs.value = auditRes.items

    void loadTrafficBuckets()

    const ts = new Date().toISOString()
    updatedAt.value = ts
    markDataFresh(ts)
  } catch (err) {
    if (seq !== detailLoadSeq || targetInstanceId !== instanceId.value) return
    if (err instanceof ApiError) localError.value = err
  } finally {
    if (seq === detailLoadSeq) {
      loading.value = false
      refreshing.value = false
    }
  }
}

async function fetchAccessDetails() {
  const targetInstanceId = instanceId.value
  if (!targetInstanceId || !canWrite.value) {
    accessDetails.value = null
    return
  }
  const seq = ++accessLoadSeq
  loadingAccess.value = true
  try {
    const details = await computeApi.getInstanceAccess(targetInstanceId)
    if (seq !== accessLoadSeq || targetInstanceId !== instanceId.value || !connectOpen.value) return
    accessDetails.value = details
  } catch (err) {
    if (seq !== accessLoadSeq || targetInstanceId !== instanceId.value) return
    if (err instanceof ApiError) localError.value = err
    accessDetails.value = null
  } finally {
    if (seq === accessLoadSeq) {
      loadingAccess.value = false
    }
  }
}

function openConnectDrawer() {
  connectOpen.value = true
  if (canWrite.value && !accessDetails.value) {
    void fetchAccessDetails()
  }
}

function closeConnectDrawer() {
  connectOpen.value = false
  // Clear plaintext RDP & sensitive access payload immediately upon closing
  revealedRdp.value = null
  accessDetails.value = null
}

function selectTab(key: DetailTabKey) {
  activeTab.value = key
  if (key === 'monitor' || key === 'overview') {
    void loadTrafficBuckets()
  }
}

function handleTabKeydown(ev: KeyboardEvent, currentIdx: number) {
  let nextIdx = -1
  if (ev.key === 'ArrowRight') nextIdx = (currentIdx + 1) % DETAIL_TABS.length
  else if (ev.key === 'ArrowLeft') nextIdx = (currentIdx - 1 + DETAIL_TABS.length) % DETAIL_TABS.length
  else if (ev.key === 'Home') nextIdx = 0
  else if (ev.key === 'End') nextIdx = DETAIL_TABS.length - 1
  if (nextIdx >= 0) {
    ev.preventDefault()
    const targetTab = DETAIL_TABS[nextIdx]
    if (targetTab) {
      selectTab(targetTab.key)
      void nextTick(() => {
        tabBtnRefs.value[targetTab.key]?.focus()
      })
    }
  }
}

async function runAction(
  action: ApiSchemas['InstanceActionType'],
  extra?: Partial<ApiSchemas['InstanceActionRequest']>,
) {
  moreOpen.value = false
  if (!instance.value || isReadonly.value) return
  if (action === 'remove_monitoring') {
    dangerActionKind.value = 'remove_monitoring'
    dangerMode.value = 'remove_monitoring'
    dangerOpen.value = true
    return
  }
  if (action === 'destroy') {
    dangerActionKind.value = 'destroy'
    dangerMode.value = 'destroy'
    dangerOpen.value = true
    return
  }

  localError.value = null
  try {
    const res = await computeApi.executeInstanceAction(
      instance.value.id,
      {
        action,
        expected_generation: instance.value.generation,
        snapshot_before_destroy: false,
        cleanup_dns: false,
        cleanup_static_ip: false,
        ...extra,
      },
      { idempotencyKey: generateIdempotencyKey() },
    )
    notice.value = `已提交动作「${action}」（任务 ID: ${res.job_id || 'accepted'}）。`
    announceStatus(notice.value, 'polite')
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

function requestUnlockProtection() {
  moreOpen.value = false
  if (!instance.value || isReadonly.value) return
  dangerActionKind.value = 'unlock_protection'
  dangerMode.value = 'high_risk'
  dangerOpen.value = true
}

function requestToggleAutoDestroy(enable: boolean) {
  moreOpen.value = false
  if (!instance.value || isReadonly.value) return
  if (enable) {
    dangerActionKind.value = 'enable_auto_destroy'
    dangerMode.value = 'high_risk'
    dangerOpen.value = true
  } else {
    void updateProtectionDirect({ auto_destroy_authorized: false })
  }
}

async function updateProtectionDirect(
  body: ApiSchemas['UpdateInstanceRequest'],
  confirmationToken?: string,
) {
  if (!instance.value) return
  localError.value = null
  try {
    instance.value = await computeApi.updateInstance(instance.value.id, body, confirmationToken)
    notice.value = '实例保护配置已更新。'
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function handleSaveMeta() {
  if (!instance.value || isReadonly.value) return
  metaBusy.value = true
  localError.value = null
  try {
    instance.value = await computeApi.updateInstance(instance.value.id, {
      alias: editMetaForm.alias.trim() || undefined,
      tags: parseTagsInput(editMetaForm.tagsInput),
    })
    editMetaOpen.value = false
    notice.value = '实例别名与标签已更新。'
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    metaBusy.value = false
  }
}

async function handleConfirmDanger(payload: ConfirmDangerPayload) {
  if (!instance.value) return
  const inst = instance.value
  dangerBusy.value = true
  localError.value = null
  try {
    if (dangerActionKind.value === 'remove_monitoring') {
      const res = await computeApi.executeInstanceAction(
        inst.id,
        {
          action: 'remove_monitoring',
          expected_generation: inst.generation,
          snapshot_before_destroy: false,
          cleanup_dns: payload.dnsPolicy === 'cleanup',
          cleanup_static_ip: false,
        },
        { idempotencyKey: generateIdempotencyKey() },
      )
      dangerOpen.value = false
      notice.value = `已将「${inst.alias}」移出面板监控（AWS 云端实例仍在运行并继续计费；任务: ${res.job_id || 'accepted'}）。`
      announceStatus(notice.value, 'polite')
    } else if (dangerActionKind.value === 'destroy') {
      const cleanupDiskIds = payload.cleanupAttachedDisks
        ? instanceDisks.value.map((d) => d.id)
        : []
      const actionParams = {
        instance_id: inst.id,
        priority_lane: 'protection_critical',
        snapshot_before_destroy: payload.createSnapshotFirst,
        cleanup_dns: payload.cleanupManagedDns,
        cleanup_static_ip: payload.cleanupStaticIp,
        cleanup_disk_ids: cleanupDiskIds,
        reason: null,
      }
      const token = await acquireComputeConfirmationToken({
        action: 'destroy',
        actionLabel: `永久销毁云端实例「${inst.alias}」`,
        resources: [
          { resource_type: 'instance', resource_id: inst.id, generation: inst.generation },
        ],
        params: actionParams,
      })
      if (!token) {
        dangerBusy.value = false
        return
      }
      const res = await computeApi.executeInstanceAction(
        inst.id,
        {
          action: 'destroy',
          expected_generation: inst.generation,
          snapshot_before_destroy: payload.createSnapshotFirst,
          cleanup_dns: payload.cleanupManagedDns,
          cleanup_static_ip: payload.cleanupStaticIp,
          cleanup_disk_ids: cleanupDiskIds.length > 0 ? cleanupDiskIds : undefined,
        },
        { confirmationToken: token, idempotencyKey: generateIdempotencyKey() },
      )
      dangerOpen.value = false
      notice.value = `已提交「${inst.alias}」永久销毁任务（${res.job_id || 'accepted'}）。`
      announceStatus(notice.value, 'assertive')
    } else if (dangerActionKind.value === 'unlock_protection') {
      const body: ApiSchemas['UpdateInstanceRequest'] = { protection_locked: false }
      const token = await acquireComputeConfirmationToken({
        action: 'instance.patch',
        actionLabel: `解除实例「${inst.alias}」销毁保护锁`,
        resources: [
          { resource_type: 'instance', resource_id: inst.id, generation: inst.generation },
        ],
        params: {
          instance_id: inst.id,
          alias: null,
          tags: null,
          notes: null,
          protection_locked: false,
          auto_destroy_authorized: null,
          expected_generation: null,
        },
      })
      if (!token) {
        dangerBusy.value = false
        return
      }
      await updateProtectionDirect(body, token)
      dangerOpen.value = false
    } else if (dangerActionKind.value === 'enable_auto_destroy') {
      const body: ApiSchemas['UpdateInstanceRequest'] = { auto_destroy_authorized: true }
      const token = await acquireComputeConfirmationToken({
        action: 'instance.patch',
        actionLabel: `授权实例「${inst.alias}」允许自动销毁`,
        resources: [
          { resource_type: 'instance', resource_id: inst.id, generation: inst.generation },
        ],
        params: {
          instance_id: inst.id,
          alias: null,
          tags: null,
          notes: null,
          protection_locked: null,
          auto_destroy_authorized: true,
          expected_generation: null,
        },
      })
      if (!token) {
        dangerBusy.value = false
        return
      }
      await updateProtectionDirect(body, token)
      dangerOpen.value = false
    }
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    dangerBusy.value = false
  }
}

async function handleRevealRdp() {
  if (!instance.value || isReadonly.value) return
  revealBusy.value = true
  localError.value = null
  try {
    const body: ApiSchemas['RevealRdpPasswordRequest'] = {
      expected_generation: instance.value.generation,
    }
    const token = await acquireComputeConfirmationToken({
      action: 'reveal_rdp',
      actionLabel: `解密获取实例「${instance.value.alias}」明文 RDP 密码`,
      resources: [
        {
          resource_type: 'instance',
          resource_id: instance.value.id,
          generation: instance.value.generation,
        },
      ],
      params: body,
    })
    if (!token) return
    revealedRdp.value = await computeApi.revealInstanceRdpPassword(instance.value.id, body, token)
    notice.value = '已一次性解密获取 Windows RDP 明文密码（关闭抽屉后立即清除，不写入日志）。'
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    revealBusy.value = false
  }
}

function addFirewallRule() {
  const cidrs = newRule.cidrs
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  const ipv6Cidrs = newRule.ipv6_cidrs
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)

  if (cidrs.length > 0 && !isValidCidrList(cidrs, false)) {
    localError.value = new ApiError({
      status: 422,
      code: 'INVALID_CIDR',
      message: 'IPv4 CIDR 格式不合法（示例：0.0.0.0/0 或 203.0.113.0/24）',
      requestId: '',
      retryable: false,
    })
    return
  }
  if (ipv6Cidrs.length > 0 && !isValidCidrList(ipv6Cidrs, true)) {
    localError.value = new ApiError({
      status: 422,
      code: 'INVALID_IPV6_CIDR',
      message: 'IPv6 CIDR 格式不合法（示例：::/0）',
      requestId: '',
      retryable: false,
    })
    return
  }

  editableRules.value.push({
    protocol: newRule.protocol,
    from_port: Number(newRule.from_port),
    to_port: Number(newRule.to_port),
    cidrs,
    ipv6_cidrs: ipv6Cidrs.length > 0 ? ipv6Cidrs : undefined,
  })
}

function removeFirewallRule(idx: number) {
  editableRules.value.splice(idx, 1)
}

function applyFirewallTemplate() {
  const tpl = firewallTemplates.value.find((t) => t.id === selectedFwTemplateId.value)
  if (!tpl) return
  if (preserveUnselected.value) {
    editableRules.value = [...editableRules.value, ...JSON.parse(JSON.stringify(tpl.rules))]
  } else {
    editableRules.value = JSON.parse(JSON.stringify(tpl.rules))
  }
  notice.value = `已将模板「${tpl.name}」规则加载到编辑区，请点击保存以同步至 AWS 并回读校验。`
}

async function saveFirewall() {
  if (!instance.value || isReadonly.value) return
  firewallBusy.value = true
  localError.value = null
  try {
    const res = await computeApi.updateInstanceFirewall(instance.value.id, {
      rules: editableRules.value,
      expected_version: firewallState.value?.version ?? 1,
      preserve_unselected: preserveUnselected.value,
    })
    notice.value = `已提交防火墙更新并触发云端回读校验（任务: ${res.job_id || 'accepted'}）。`
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    firewallBusy.value = false
  }
}

async function handleCreateSnapshot() {
  if (!instance.value || isReadonly.value || !snapName.value.trim()) return
  snapBusy.value = true
  localError.value = null
  try {
    const res = await computeApi.createSnapshot({
      instance_id: instance.value.id,
      name: snapName.value.trim(),
    })
    snapModalOpen.value = false
    snapName.value = ''
    notice.value = `已提交手动快照任务（${res.job_id || 'accepted'}）。`
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    snapBusy.value = false
  }
}

async function handleRefreshTraffic() {
  if (!instance.value || isReadonly.value) return
  localError.value = null
  try {
    const res = await computeApi.refreshInstanceTraffic(instance.value.id)
    notice.value = `已触发流量数据刷新（任务: ${res.job_id || 'accepted'}）。`
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

function openExtendCountdown(cd: ApiSchemas['DestructionCountdown']) {
  extendTarget.value = cd
  extendMinutes.value = 60
  extendReason.value = ''
  extendModalOpen.value = true
}

async function submitExtendCountdown() {
  if (!extendTarget.value || isReadonly.value) return
  extendBusy.value = true
  localError.value = null
  try {
    await computeApi.extendDestructionCountdown(extendTarget.value.id, {
      extend_minutes: Number(extendMinutes.value) || 60,
      expected_version: extendTarget.value.version,
      reason: extendReason.value.trim() || null,
    })
    extendModalOpen.value = false
    notice.value = '已延期待销毁倒计时。'
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    extendBusy.value = false
  }
}

async function handleCancelCountdown(cd: ApiSchemas['DestructionCountdown']) {
  if (isReadonly.value) return
  localError.value = null
  try {
    await computeApi.cancelDestructionCountdown(cd.id)
    notice.value = `已取消待销毁倒计时 ${cd.id}。`
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

function handleDocumentClick(ev: MouseEvent) {
  if (moreOpen.value && moreWrapRef.value && !moreWrapRef.value.contains(ev.target as Node)) {
    moreOpen.value = false
  }
}

function handleDocumentKeydown(ev: KeyboardEvent) {
  if (ev.key === 'Escape' && moreOpen.value) {
    moreOpen.value = false
  }
}

watch(
  () => route.params.id,
  () => {
    detailLoadSeq++
    trafficLoadSeq++
    accessLoadSeq++
    connectOpen.value = false
    revealedRdp.value = null
    accessDetails.value = null
    copiedField.value = null
    copyFallbackNotice.value = ''
    trafficPoints.value = []
    chartError.value = null
    instance.value = null
    void loadAll()
  },
)

onMounted(async () => {
  if (typeof document !== 'undefined') {
    document.addEventListener('click', handleDocumentClick)
    document.addEventListener('keydown', handleDocumentKeydown)
  }
  await loadAll()
  unsubSse = subscribeSseEvents((ev) => {
    if (
      ev.event_type.startsWith('instance.') ||
      ev.event_type === 'countdown.updated' ||
      ev.event_type === 'traffic.breaker_updated'
    ) {
      void loadAll(true)
    }
  })
})

onBeforeUnmount(() => {
  unsubSse?.()
  // Clear sensitive credentials from memory on unmount
  revealedRdp.value = null
  accessDetails.value = null
  if (copyTimer) clearTimeout(copyTimer)
  if (typeof document !== 'undefined') {
    document.removeEventListener('click', handleDocumentClick)
    document.removeEventListener('keydown', handleDocumentKeydown)
  }
})
</script>

<template>
  <div class="cp-page cp-compute-page" data-testid="instance-detail-view">
    <PageHeader
      :title="displayName"
      back-to="/instances"
      back-label="服务器"
      breadcrumb="实例详情"
      :show-live-status="false"
    >
      <template #badge>
        <OsIcon
          v-if="instance"
          :platform="instance.platform"
          :blueprint-id="instance.blueprint_id"
          :size="48"
          class="cp-detail-os-icon"
        />
        <div v-if="instance && stateMeta" class="cp-detail-identity-meta">
          <span
            class="cp-detail-state-pill"
            :class="`is-${stateMeta.tone}`"
            data-testid="detail-state-badge"
          >
            <span
              class="cp-status-dot"
              :style="{ backgroundColor: stateMeta.dotColor }"
              aria-hidden="true"
            />
            <span>{{ stateMeta.label }}</span>
          </span>
          <span class="cp-detail-sep" aria-hidden="true">|</span>
          <span class="cp-detail-region">
            <CpIcon name="globe" :size="15" />
            <span>{{ getInstanceRegionLabel(instance.region) }}</span>
          </span>
          <span
            v-if="!instance.monitored"
            class="cp-badge cp-badge-warning"
            data-testid="detail-unmonitored-badge"
          >
            已移除监控
          </span>
        </div>
      </template>

      <template #actions>
        <template v-if="instance">
          <button
            type="button"
            class="cp-btn cp-btn-primary cp-detail-connect-btn"
            data-testid="detail-connect-btn"
            @click="openConnectDrawer"
          >
            <CpIcon :name="instance.platform === 'windows' ? 'desktop' : 'terminal'" :size="18" />
            <span>{{ instance.platform === 'windows' ? 'RDP 连接' : 'SSH 连接' }}</span>
          </button>

          <button
            v-if="instance.state === 'stopped'"
            type="button"
            class="cp-btn cp-btn-primary"
            :disabled="startDisabled"
            data-testid="detail-start-btn"
            @click="runAction('start')"
          >
            <CpIcon name="play" :size="16" />
            <span>开机</span>
          </button>

          <button
            type="button"
            class="cp-btn"
            :disabled="isReadonly"
            data-testid="detail-reboot-btn"
            @click="runAction('reboot')"
          >
            <CpIcon name="restart" :size="16" />
            <span>重启</span>
          </button>

          <div ref="moreWrapRef" class="cp-more-actions-wrap">
            <button
              type="button"
              class="cp-btn"
              :aria-expanded="moreOpen"
              aria-haspopup="menu"
              data-testid="detail-more-actions-btn"
              @click.stop="moreOpen = !moreOpen"
            >
              <span>更多操作</span>
              <CpIcon name="chevron-down" :size="16" />
            </button>

            <div
              v-show="moreOpen"
              class="cp-dropdown-menu cp-detail-more-menu"
              role="menu"
              aria-label="实例更多操作"
            >
              <div class="cp-menu-group-title">电源与同步</div>
              <button
                type="button"
                class="cp-dropdown-item"
                role="menuitem"
                :disabled="startDisabled || instance.state === 'running'"
                @click="runAction('start')"
              >
                <CpIcon name="play" :size="15" />
                <span>开机</span>
              </button>
              <button
                type="button"
                class="cp-dropdown-item"
                role="menuitem"
                :disabled="isReadonly || instance.state === 'stopped'"
                data-testid="detail-stop-btn"
                @click="runAction('stop')"
              >
                <CpIcon name="pause" :size="15" />
                <span>关机</span>
              </button>
              <button
                type="button"
                class="cp-dropdown-item"
                role="menuitem"
                :disabled="refreshing"
                data-testid="detail-refresh-btn"
                @click="moreOpen = false; loadAll(true)"
              >
                <CpIcon name="refresh" :size="15" />
                <span>{{ refreshing ? '刷新中…' : '刷新页面数据' }}</span>
              </button>
              <button
                type="button"
                class="cp-dropdown-item"
                role="menuitem"
                :disabled="isReadonly"
                @click="runAction('refresh')"
              >
                <CpIcon name="refresh" :size="15" />
                <span>同步云端状态</span>
              </button>

              <div class="cp-dropdown-divider" />
              <div class="cp-menu-group-title">网络与信息</div>
              <button
                type="button"
                class="cp-dropdown-item"
                role="menuitem"
                :disabled="rotateIpDisabled"
                data-testid="detail-rotate-ip-btn"
                @click="runAction('rotate_ip')"
              >
                <CpIcon name="globe" :size="15" />
                <span>更换公网 IP</span>
              </button>
              <button
                type="button"
                class="cp-dropdown-item"
                role="menuitem"
                :disabled="isReadonly"
                data-testid="detail-snapshot-btn"
                @click="moreOpen = false; snapModalOpen = true"
              >
                <CpIcon name="snapshot" :size="15" />
                <span>创建快照</span>
              </button>
              <button
                type="button"
                class="cp-dropdown-item"
                role="menuitem"
                :disabled="isReadonly"
                data-testid="detail-edit-meta-btn"
                @click="moreOpen = false; editMetaOpen = true"
              >
                <CpIcon name="edit" :size="15" />
                <span>编辑信息（别名与标签）</span>
              </button>

              <div class="cp-dropdown-divider" />
              <div class="cp-menu-group-title">策略与保护</div>
              <button
                type="button"
                class="cp-dropdown-item"
                role="menuitem"
                :disabled="isReadonly"
                @click="moreOpen = false; policyModalOpen = true"
              >
                <CpIcon name="traffic" :size="15" />
                <span>应用流量策略</span>
              </button>
              <button
                v-if="instance.protection_locked"
                type="button"
                class="cp-dropdown-item"
                role="menuitem"
                :disabled="isReadonly"
                @click="requestUnlockProtection"
              >
                <CpIcon name="shield" :size="15" />
                <span>解除销毁保护锁</span>
              </button>
              <button
                v-else
                type="button"
                class="cp-dropdown-item"
                role="menuitem"
                :disabled="isReadonly"
                @click="moreOpen = false; updateProtectionDirect({ protection_locked: true })"
              >
                <CpIcon name="shield" :size="15" />
                <span>开启销毁保护锁</span>
              </button>

              <button
                v-if="!instance.monitored"
                type="button"
                class="cp-dropdown-item"
                role="menuitem"
                :disabled="isReadonly"
                @click="runAction('re_monitor')"
              >
                <CpIcon name="eye" :size="15" />
                <span>重新纳管监控</span>
              </button>

              <div class="cp-dropdown-divider" />
              <button
                type="button"
                class="cp-dropdown-item cp-dropdown-item--warning"
                role="menuitem"
                :disabled="isReadonly || !instance.monitored"
                @click="runAction('remove_monitoring')"
              >
                <CpIcon name="warning" :size="15" />
                <span>移除面板监控</span>
              </button>
              <button
                type="button"
                class="cp-dropdown-item cp-dropdown-item--danger"
                role="menuitem"
                :disabled="isReadonly || instance.protection_locked || !allowDestroy"
                @click="runAction('destroy')"
              >
                <CpIcon name="trash" :size="15" />
                <span>永久销毁 AWS 实例</span>
              </button>
            </div>
          </div>
        </template>
      </template>
    </PageHeader>

    <ErrorBanner
      :error="localError"
      :allow-retry="Boolean(localError?.retryable)"
      @retry="loadAll(true)"
      @dismiss="localError = null"
    />

    <div
      v-if="notice"
      class="cp-notice-box cp-notice-success"
      role="status"
      aria-live="polite"
      data-testid="detail-notice"
    >
      {{ notice }}
    </div>

    <!-- Loading Skeleton -->
    <div v-if="loading" class="cp-form-stack" role="status" aria-label="正在加载实例详情">
      <div class="cp-grid-4">
        <div v-for="n in 4" :key="n" class="cp-skeleton-card" style="min-height: 112px;">
          <div class="cp-skeleton-line" style="width: 45%;" />
          <div class="cp-skeleton-line" style="width: 65%; height: 24px;" />
        </div>
      </div>
      <div class="cp-skeleton-chart" style="height: 348px;" />
    </div>

    <template v-else-if="instance">
      <!-- Dangerous Alerts / Locks / Countdowns Strip (only rendered when active) -->
      <div
        v-if="!instance.monitored || instanceBreakers.length > 0 || activeCountdowns.length > 0"
        class="cp-detail-alerts"
      >
        <div
          v-if="!instance.monitored"
          class="cp-notice-box cp-notice-warning cp-alert-flex"
          role="status"
        >
          <span>该实例已移除面板监控，AWS 云端实例仍在运行并继续计费。</span>
          <button
            type="button"
            class="cp-btn cp-btn-sm cp-btn-primary"
            :disabled="isReadonly"
            data-testid="detail-remonitor-btn"
            @click="runAction('re_monitor')"
          >
            重新纳管监控
          </button>
        </div>

        <div
          v-for="brk in instanceBreakers"
          :key="brk.id"
          class="cp-notice-box cp-notice-danger cp-alert-flex"
          role="alert"
          data-testid="detail-breaker-banner"
        >
          <div>
            <strong>流量熔断锁生效中（{{ brk.status }}）：</strong> {{ brk.reason }}
            · 周期 {{ brk.period }} · 已用 {{ formatBytes(brk.evidence_used_bytes) }} / 阈值 {{ formatBytes(brk.evidence_threshold_bytes) }}
          </div>
          <RouterLink to="/traffic/breakers" class="cp-btn cp-btn-sm">
            前往熔断锁管理 →
          </RouterLink>
        </div>

        <div
          v-for="cd in activeCountdowns"
          :key="cd.id"
          class="cp-notice-box cp-notice-danger cp-alert-flex"
          role="alert"
          data-testid="detail-countdown-banner"
        >
          <div>
            <strong>待销毁倒计时预警（{{ countdownStatusMeta(cd.status).label }}）：</strong>
            预计执行 {{ formatUtcDateTime(cd.execute_after) }} · 触发路径：{{ cd.trigger_path }} · v{{ cd.version }}
          </div>
          <div class="cp-row-actions">
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="isReadonly"
              data-testid="extend-countdown-btn"
              @click="openExtendCountdown(cd)"
            >
              延后倒计时
            </button>
            <button
              type="button"
              class="cp-btn cp-btn-sm cp-btn-warning"
              :disabled="isReadonly"
              data-testid="cancel-countdown-btn"
              @click="handleCancelCountdown(cd)"
            >
              取消待销毁
            </button>
          </div>
        </div>
      </div>

      <!-- 6 Underline Tabs -->
      <nav class="cp-tabs-underline" role="tablist" aria-label="实例详情分组标签">
        <button
          v-for="(tab, idx) in DETAIL_TABS"
          :key="tab.key"
          :ref="(el) => { tabBtnRefs[tab.key] = el as HTMLButtonElement | null }"
          type="button"
          role="tab"
          class="cp-tab-underline"
          :class="{ 'is-active': activeTab === tab.key }"
          :aria-selected="activeTab === tab.key"
          :tabindex="activeTab === tab.key ? 0 : -1"
          :data-testid="tab.testId"
          @click="selectTab(tab.key)"
          @keydown="handleTabKeydown($event, idx)"
        >
          {{ tab.label }}
        </button>
      </nav>

      <!-- Tab 1: 概览 -->
      <section
        v-if="activeTab === 'overview'"
        class="cp-detail-overview-stack"
        role="tabpanel"
        data-testid="panel-overview"
      >
        <!-- Row 1: 4 Spec KPI Cards -->
        <div class="cp-detail-kpi-grid">
          <div class="cp-card-compact cp-detail-kpi-card">
            <div class="cp-kpi-icon-badge is-mint" aria-hidden="true">
              <CpIcon name="cpu" :size="24" />
            </div>
            <div class="cp-kpi-body">
              <span class="cp-kpi-label">CPU</span>
              <strong class="cp-kpi-val cp-num">{{ instance.cpu_count }} vCPU</strong>
            </div>
          </div>

          <div class="cp-card-compact cp-detail-kpi-card">
            <div class="cp-kpi-icon-badge is-purple" aria-hidden="true">
              <CpIcon name="memory" :size="24" />
            </div>
            <div class="cp-kpi-body">
              <span class="cp-kpi-label">内存</span>
              <strong class="cp-kpi-val cp-num">{{ instance.ram_size_gb }} GiB</strong>
            </div>
          </div>

          <div class="cp-card-compact cp-detail-kpi-card">
            <div class="cp-kpi-icon-badge is-peach" aria-hidden="true">
              <CpIcon name="disk" :size="24" />
            </div>
            <div class="cp-kpi-body">
              <span class="cp-kpi-label">系统盘</span>
              <strong class="cp-kpi-val cp-num">{{ instance.disk_size_gb }} GB</strong>
            </div>
          </div>

          <div class="cp-card-compact cp-detail-kpi-card cp-detail-kpi-traffic">
            <div class="cp-kpi-top-row">
              <div class="cp-kpi-icon-badge is-aqua" aria-hidden="true">
                <CpIcon name="swap" :size="24" />
              </div>
              <div class="cp-kpi-body">
                <span class="cp-kpi-label">本月流量</span>
                <strong class="cp-kpi-val cp-num">
                  {{ trafficProgress?.usedLabel }} / {{ trafficProgress?.quotaLabel }}
                </strong>
              </div>
            </div>
            <div v-if="trafficProgress && trafficProgress.percent !== null" class="cp-kpi-progress-row">
              <div class="cp-progress-track cp-kpi-track">
                <div
                  class="cp-progress-fill"
                  :class="
                    trafficProgress.barTone === 'warning'
                      ? 'warn'
                      : trafficProgress.barTone === 'purple'
                        ? 'is-muted'
                        : ''
                  "
                  :style="{ width: `${trafficProgress.percent}%` }"
                />
              </div>
              <span class="cp-kpi-pct cp-num">{{ trafficProgress.rawPercent }}%</span>
            </div>
          </div>
        </div>

        <!-- Row 2 (63:37): TrafficTrendChart + 实例信息 -->
        <div class="cp-detail-row2">
          <div class="cp-card cp-detail-chart-card">
            <div class="cp-detail-card-head">
              <h2 class="cp-card-title" style="font-size: 20px; line-height: 28px;">流量趋势</h2>
              <select
                v-model="chartRange"
                class="cp-select cp-detail-range-select"
                aria-label="选择流量趋势时间范围"
                @change="loadTrafficBuckets"
              >
                <option value="24h">近 24 小时</option>
                <option value="7d">近 7 天</option>
                <option value="30d">近 30 天</option>
              </select>
            </div>

            <TrafficTrendChart
              :points="trafficPoints"
              :loading="chartLoading"
              :error="chartError"
              :height="240"
              title="实例流量趋势"
              @retry="loadTrafficBuckets"
            />
          </div>

          <div class="cp-card cp-detail-info-card">
            <div class="cp-detail-card-head">
              <h2 class="cp-card-title" style="font-size: 20px; line-height: 28px;">实例信息</h2>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-ghost"
                @click="showExtendedInfo = !showExtendedInfo"
              >
                {{ showExtendedInfo ? '收起扩展' : '展开扩展' }}
              </button>
            </div>

            <dl class="cp-info-rows">
              <div class="cp-info-row">
                <dt>云账号</dt>
                <dd>{{ instance.account_alias }}</dd>
              </div>
              <div class="cp-info-row">
                <dt>区域</dt>
                <dd class="cp-mono">{{ instance.region }}</dd>
              </div>
              <div class="cp-info-row">
                <dt>操作系统</dt>
                <dd>{{ osDisplayName }}</dd>
              </div>
              <div class="cp-info-row">
                <dt>公网 IPv4</dt>
                <dd class="cp-info-copy-val cp-num">
                  <span>{{ instance.public_ipv4 || '暂无' }}</span>
                  <button
                    v-if="instance.public_ipv4"
                    type="button"
                    class="cp-inline-copy-btn"
                    :aria-label="`复制公网 IPv4 ${instance.public_ipv4}`"
                    @click="copyField(instance.public_ipv4, 'pub_v4', '公网 IPv4')"
                  >
                    <CpIcon :name="copiedField === 'pub_v4' ? 'check' : 'copy'" :size="15" />
                  </button>
                </dd>
              </div>
              <div class="cp-info-row">
                <dt>私网 IPv4</dt>
                <dd class="cp-info-copy-val cp-num">
                  <span>{{ instance.private_ipv4 || '—' }}</span>
                  <button
                    v-if="instance.private_ipv4"
                    type="button"
                    class="cp-inline-copy-btn"
                    :aria-label="`复制私网 IPv4 ${instance.private_ipv4}`"
                    @click="copyField(instance.private_ipv4, 'priv_v4', '私网 IPv4')"
                  >
                    <CpIcon :name="copiedField === 'priv_v4' ? 'check' : 'copy'" :size="15" />
                  </button>
                </dd>
              </div>
              <div v-if="canWrite && accessDetails" class="cp-info-row">
                <dt>{{ instance.platform === 'windows' ? 'Windows 用户' : 'SSH 用户' }}</dt>
                <dd class="cp-mono">{{ accessDetails.username }}</dd>
              </div>
              <div class="cp-info-row">
                <dt>销毁保护</dt>
                <dd>
                  <span
                    class="cp-protection-inline"
                    :class="instance.protection_locked ? 'is-locked' : 'is-unlocked'"
                    data-testid="detail-protection-badge"
                  >
                    <CpIcon name="shield" :size="16" />
                    <span>{{ instance.protection_locked ? '已开启' : '已解除' }}</span>
                  </span>
                </dd>
              </div>
            </dl>

            <div
              v-if="copyFallbackNotice"
              class="cp-notice-box cp-notice-warning"
              role="alert"
              data-testid="detail-copy-fallback"
            >
              {{ copyFallbackNotice }}
            </div>

            <dl v-if="showExtendedInfo" class="cp-info-rows cp-info-extended">
              <div class="cp-info-row">
                <dt>IPv6 地址</dt>
                <dd class="cp-mono">{{ instance.ipv6_addresses?.join(', ') || '无' }}</dd>
              </div>
              <div class="cp-info-row">
                <dt>云端 ARN</dt>
                <dd class="cp-mono" style="font-size: 12px;">{{ instance.cloud_arn }}</dd>
              </div>
              <div class="cp-info-row">
                <dt>代次 / 同步</dt>
                <dd class="cp-num">gen={{ instance.generation }} · {{ formatUtcDateTime(instance.last_synced_at) }}</dd>
              </div>
              <div class="cp-info-row">
                <dt>归属 / 密钥</dt>
                <dd>{{ instance.owner_username || instance.owner_user_id }} · {{ instance.ssh_key_name || '—' }}</dd>
              </div>
              <div class="cp-info-row">
                <dt>到期时间</dt>
                <dd class="cp-num">{{ formatUtcDateTime(instance.expires_at) }}</dd>
              </div>
              <div class="cp-info-row">
                <dt>标签</dt>
                <dd>{{ formatTagsInput(instance.tags) || '无标签' }}</dd>
              </div>
            </dl>
          </div>
        </div>

        <!-- Row 3 (55:45): 最近任务 + 关联资源 -->
        <div class="cp-detail-row3">
          <div class="cp-card">
            <div class="cp-detail-card-head">
              <h2 class="cp-card-title" style="font-size: 20px; line-height: 28px;">最近任务</h2>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-ghost"
                @click="selectTab('logs')"
              >
                <span>查看全部</span>
                <CpIcon name="arrow-up-right" :size="15" />
              </button>
            </div>

            <div v-if="topThreeJobs.length === 0" class="cp-empty-inline">
              暂无最近任务记录。
            </div>
            <ul v-else class="cp-recent-jobs-list">
              <li v-for="j in topThreeJobs" :key="j.id" class="cp-recent-job-row">
                <div class="cp-job-left">
                  <span class="cp-job-icon-box" aria-hidden="true">
                    <CpIcon
                      :name="
                        j.job_type.includes('snapshot')
                          ? 'snapshot'
                          : j.job_type.includes('firewall')
                            ? 'shield'
                            : 'refresh'
                      "
                      :size="16"
                    />
                  </span>
                  <span class="cp-job-name">{{ jobLabel(j.job_type) }}</span>
                </div>
                <span :class="jobStatusMeta(j.status).badgeClass">
                  {{ jobStatusMeta(j.status).label }}
                </span>
                <span class="cp-job-time cp-num" :title="formatUtcDateTime(j.updated_at)">
                  {{ formatCompactDateTime(j.updated_at, auth.state.user?.timezone) }}
                </span>
              </li>
            </ul>
          </div>

          <div class="cp-card">
            <div class="cp-detail-card-head">
              <h2 class="cp-card-title" style="font-size: 20px; line-height: 28px;">关联资源</h2>
            </div>

            <div class="cp-related-list">
              <RouterLink to="/static-ips" class="cp-related-row">
                <span class="cp-related-left">
                  <CpIcon name="globe" :size="18" />
                  <span>静态 IP</span>
                </span>
                <span class="cp-related-right cp-num">
                  <span>{{ instance.is_static_ip ? (instance.public_ipv4 || instance.static_ip_id) : '未绑定' }}</span>
                  <CpIcon name="chevron-right" :size="16" />
                </span>
              </RouterLink>

              <RouterLink
                :to="
                  instanceDnsBindings.length === 1 && instanceDnsBindings[0]
                    ? `/dns/bindings/${instanceDnsBindings[0].id}`
                    : '/dns/bindings'
                "
                class="cp-related-row"
              >
                <span class="cp-related-left">
                  <CpIcon name="dns" :size="18" />
                  <span>DNS 绑定</span>
                </span>
                <span class="cp-related-right">
                  <span>
                    {{
                      instanceDnsBindings[0]?.fqdn ||
                        (instance.dns_binding_ids?.length ? `${instance.dns_binding_ids.length} 个` : '未绑定')
                    }}
                  </span>
                  <CpIcon name="chevron-right" :size="16" />
                </span>
              </RouterLink>

              <button type="button" class="cp-related-row" @click="selectTab('storage')">
                <span class="cp-related-left">
                  <CpIcon name="snapshot" :size="18" />
                  <span>快照</span>
                </span>
                <span class="cp-related-right cp-num">
                  <span>{{ instanceSnapshots.length }} 个</span>
                  <CpIcon name="chevron-right" :size="16" />
                </span>
              </button>

              <button type="button" class="cp-related-row" @click="selectTab('storage')">
                <span class="cp-related-left">
                  <CpIcon name="disk" :size="18" />
                  <span>关联磁盘</span>
                </span>
                <span class="cp-related-right cp-num">
                  <span>{{ instanceDisks.length }} 块</span>
                  <CpIcon name="chevron-right" :size="16" />
                </span>
              </button>
            </div>
          </div>
        </div>

        <!-- Protection & Strictly Separated Unmonitor vs Destroy Zone (below first screen) -->
        <section class="cp-card cp-form-stack" aria-label="安全保护与生命周期管理">
          <div class="cp-danger-divider">
            <div class="cp-row-actions">
              <span>销毁保护锁：<strong>{{ instance.protection_locked ? '已开启' : '已解除' }}</strong></span>
              <button
                v-if="instance.protection_locked"
                type="button"
                class="cp-btn cp-btn-sm"
                :disabled="isReadonly"
                data-testid="unlock-protection-btn"
                @click="requestUnlockProtection"
              >
                解除销毁保护锁（需重认证）
              </button>
              <button
                v-else
                type="button"
                class="cp-btn cp-btn-sm"
                :disabled="isReadonly"
                data-testid="lock-protection-btn"
                @click="updateProtectionDirect({ protection_locked: true })"
              >
                重新开启销毁保护锁
              </button>
            </div>

            <div class="cp-row-actions">
              <span>自动销毁授权：<strong>{{ instance.auto_destroy_authorized ? '已授权' : '未授权' }}</strong></span>
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :disabled="isReadonly"
                data-testid="toggle-auto-destroy-btn"
                @click="requestToggleAutoDestroy(!instance.auto_destroy_authorized)"
              >
                {{ instance.auto_destroy_authorized ? '撤销自动销毁授权' : '授权自动销毁（需重认证）' }}
              </button>
            </div>
          </div>

          <div class="cp-grid-2">
            <div class="cp-unmonitor-zone" data-testid="unmonitor-zone">
              <strong>移除面板监控（unmonitor）— 非破坏性操作</strong>
              <p class="cp-field-help" style="color: inherit;">
                仅移除面板纳管与自动化策略，保留历史用量与账本；<strong>AWS 云端实例仍将继续运行并产生云端费用！</strong>
              </p>
              <div>
                <button
                  type="button"
                  class="cp-btn cp-btn-sm cp-btn-warning"
                  :disabled="isReadonly || !instance.monitored"
                  data-testid="detail-unmonitor-btn"
                  @click="runAction('remove_monitoring')"
                >
                  仅移除监控 (unmonitor)
                </button>
              </div>
            </div>

            <div class="cp-destroy-zone" data-testid="destroy-zone">
              <strong>永久销毁 AWS 云端实例（destroy）— 高危不可逆</strong>
              <p class="cp-field-help" style="color: inherit;">
                将调用 AWS DeleteInstance 永久销毁云端主机，必须解除保护锁并完成 5 分钟安全重认证与单次确认凭证。
              </p>
              <div>
                <DisabledActionHint
                  id="detail-destroy-hint"
                  :disabled="isReadonly || instance.protection_locked || !allowDestroy"
                  :reason-code="
                    isReadonly
                      ? 'READONLY_OR_INSUFFICIENT_SCOPE'
                      : instance.protection_locked
                        ? 'PROTECTION_LOCKED'
                        : undefined
                  "
                  :reason="
                    !isReadonly && !instance.protection_locked && !allowDestroy
                      ? '当前账号配额策略已禁止销毁云端实例，请联系管理员调整销毁权限'
                      : undefined
                  "
                  :action-label="
                    !isReadonly && !instance.protection_locked && !allowDestroy
                      ? '查看我的配额'
                      : undefined
                  "
                  :action-to="
                    !isReadonly && !instance.protection_locked && !allowDestroy
                      ? '/settings/quotas'
                      : undefined
                  "
                >
                  <template #default="{ describedBy, disabled }">
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-danger"
                      :disabled="disabled"
                      :aria-describedby="describedBy"
                      data-testid="detail-destroy-btn"
                      @click="runAction('destroy')"
                    >
                      永久销毁 AWS 云端实例 (destroy)
                    </button>
                  </template>
                </DisabledActionHint>
              </div>
            </div>
          </div>
        </section>
      </section>

      <!-- Tab 2: 监控 -->
      <section
        v-else-if="activeTab === 'monitor'"
        class="cp-form-stack"
        role="tabpanel"
        data-testid="panel-monitor"
      >
        <div class="cp-card">
          <div class="cp-detail-card-head">
            <div>
              <h2 class="cp-card-title" style="font-size: 20px;">实例流量监控与粒度序列</h2>
              <p class="cp-field-help">控制用量口径、完整性、采样时间与时间桶明细。</p>
            </div>
            <div class="cp-row-actions">
              <select
                v-model="chartGranularity"
                class="cp-select"
                style="width: auto;"
                aria-label="采样粒度"
                @change="loadTrafficBuckets"
              >
                <option value="300s">5 分钟 (300s)</option>
                <option value="hourly">小时 (hourly)</option>
                <option value="daily">按天 (daily)</option>
              </select>
              <select
                v-model="chartRange"
                class="cp-select"
                style="width: auto;"
                aria-label="时间范围"
                @change="loadTrafficBuckets"
              >
                <option value="24h">近 24 小时</option>
                <option value="7d">近 7 天</option>
                <option value="30d">近 30 天</option>
              </select>
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :disabled="isReadonly"
                @click="handleRefreshTraffic"
              >
                <CpIcon name="refresh" :size="14" />
                <span>刷新流量采集</span>
              </button>
              <RouterLink to="/traffic" class="cp-btn cp-btn-sm">
                前往流量总览
              </RouterLink>
            </div>
          </div>

          <TrafficTrendChart
            :points="trafficPoints"
            :loading="chartLoading"
            :error="chartError"
            :threshold-bytes="instance.traffic_quota_bytes"
            threshold-label="月度配额"
            :height="300"
            title="实例监控流量趋势"
            @retry="loadTrafficBuckets"
          />
        </div>

        <div class="cp-card">
          <h3 style="margin: 0 0 12px; font-size: 16px;">实例流量摘要</h3>
          <div v-if="trafficSummary" class="cp-kv-list">
            <div class="cp-kv-item">
              <dt>总流量（In + Out）</dt>
              <dd class="cp-num">
                {{ formatBytes(trafficSummary.total_bytes) }} (入 {{ formatBytes(trafficSummary.network_in_bytes) }} / 出 {{ formatBytes(trafficSummary.network_out_bytes) }})
              </dd>
            </div>
            <div class="cp-kv-item">
              <dt>配额与剩余</dt>
              <dd class="cp-num">{{ formatBytes(trafficSummary.quota_bytes) }} / 剩余 {{ formatBytes(trafficSummary.remaining_bytes) }}</dd>
            </div>
            <div class="cp-kv-item">
              <dt>完整性 / 口径来源</dt>
              <dd>{{ trafficSummary.completeness }} / {{ trafficSummary.quota_source }}{{ trafficSummary.stale ? '（数据已过期）' : '' }}</dd>
            </div>
            <div class="cp-kv-item">
              <dt>上次采集 / 下次采集</dt>
              <dd class="cp-num">{{ formatUtcDateTime(trafficSummary.last_collected_at) }} → {{ formatUtcDateTime(trafficSummary.next_collection_at) }}</dd>
            </div>
          </div>
          <div v-else class="cp-empty-state">暂未采集到该实例流量统计。</div>
        </div>
      </section>

      <!-- Tab 3: 网络与防火墙 -->
      <section
        v-else-if="activeTab === 'firewall'"
        class="cp-form-stack"
        role="tabpanel"
        data-testid="panel-firewall"
      >
        <div class="cp-card">
          <div class="cp-compute-header" style="margin-bottom: 12px;">
            <h2 style="margin: 0; font-size: 18px;">网络地址与静态 IP / DDNS</h2>
            <div class="cp-row-actions">
              <DisabledActionHint
                id="fw-rotate-hint"
                :disabled="rotateIpDisabled"
                :reason-code="isReadonly ? 'READONLY_OR_INSUFFICIENT_SCOPE' : 'STATIC_IP_OR_IPV6_ONLY'"
              >
                <template #default="{ describedBy, disabled }">
                  <button
                    type="button"
                    class="cp-btn cp-btn-sm"
                    :disabled="disabled"
                    :aria-describedby="describedBy"
                    @click="runAction('rotate_ip')"
                  >
                    更换公网 IP
                  </button>
                </template>
              </DisabledActionHint>
              <RouterLink to="/dns/bindings" class="cp-btn cp-btn-sm">DNS 绑定中心</RouterLink>
            </div>
          </div>

          <dl class="cp-kv-list">
            <div class="cp-kv-item"><dt>协议栈类型</dt><dd>{{ instance.ip_address_type }}</dd></div>
            <div class="cp-kv-item">
              <dt>公网 IPv4</dt>
              <dd class="cp-num">
                <code>{{ instance.public_ipv4 || '无' }}</code>
                <span v-if="instance.is_static_ip" class="cp-badge cp-badge-primary" style="margin-left: 6px;">静态 IPv4</span>
              </dd>
            </div>
            <div class="cp-kv-item"><dt>内网 IPv4</dt><dd class="cp-num"><code>{{ instance.private_ipv4 || '—' }}</code></dd></div>
            <div class="cp-kv-item"><dt>IPv6 地址</dt><dd class="cp-mono">{{ instance.ipv6_addresses?.join(', ') || '无' }}</dd></div>
            <div class="cp-kv-item"><dt>静态 IP ID</dt><dd class="cp-mono">{{ instance.static_ip_id || '未绑定静态 IP' }}</dd></div>
            <div class="cp-kv-item"><dt>地址展示优先级</dt><dd>{{ addressInfo?.label }}</dd></div>
          </dl>

          <div v-if="instanceDnsBindings.length > 0" style="margin-top: 16px;">
            <h3 style="margin: 0 0 8px; font-size: 15px;">关联 DDNS 绑定</h3>
            <div class="cp-table-wrap">
              <table class="cp-table">
                <thead>
                  <tr><th>FQDN</th><th>模式</th><th>A / AAAA 状态</th><th>同步状态</th><th>最近同步</th></tr>
                </thead>
                <tbody>
                  <tr v-for="dns in instanceDnsBindings" :key="dns.id">
                    <td><RouterLink :to="`/dns/bindings/${dns.id}`">{{ dns.fqdn }}</RouterLink></td>
                    <td>{{ dns.record_mode }}</td>
                    <td>A: {{ dns.a_status || '—' }} / AAAA: {{ dns.aaaa_status || '—' }}</td>
                    <td>{{ dns.sync_status }}</td>
                    <td class="cp-num">{{ formatUtcDateTime(dns.last_synced_at) }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <div class="cp-card cp-form-stack">
          <div class="cp-compute-header">
            <div>
              <h2 style="margin: 0; font-size: 18px;">防火墙规则配置与云端回读校验</h2>
              <p v-if="firewallState" class="cp-field-help cp-num">
                当前版本 v{{ firewallState.version ?? 1 }} · 最近云端校验：{{ formatUtcDateTime(firewallState.verified_at) }}
              </p>
            </div>
            <div class="cp-row-actions">
              <select v-model="selectedFwTemplateId" class="cp-select" style="width: auto; min-width: 180px;" aria-label="选择防火墙模板" :disabled="isReadonly">
                <option value="">选择模板套用…</option>
                <option v-for="fw in firewallTemplates" :key="fw.id" :value="fw.id">
                  {{ fw.name }} ({{ fw.rules.length }} 条)
                </option>
              </select>
              <button type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly || !selectedFwTemplateId" @click="applyFirewallTemplate">
                应用模板
              </button>
            </div>
          </div>

          <label class="cp-check-label">
            <input v-model="preserveUnselected" type="checkbox" :disabled="isReadonly" />
            <span>保留未选中的现有规则（preserve_unselected）</span>
          </label>

          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>协议</th>
                  <th>端口范围（-1 表示全部）</th>
                  <th>IPv4 CIDR</th>
                  <th>IPv6 CIDR</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="(rule, idx) in editableRules" :key="idx">
                  <td>{{ rule.protocol.toUpperCase() }}</td>
                  <td class="cp-num">{{ rule.from_port }} ~ {{ rule.to_port }}</td>
                  <td><code>{{ rule.cidrs.join(', ') || '—' }}</code></td>
                  <td><code>{{ rule.ipv6_cidrs?.join(', ') || '—' }}</code></td>
                  <td>
                    <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="isReadonly" @click="removeFirewallRule(idx)">
                      移除
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div v-if="!isReadonly" class="cp-grid-4" style="align-items: end;">
            <div class="cp-field-group">
              <label for="fw-proto">协议</label>
              <select id="fw-proto" v-model="newRule.protocol" class="cp-select">
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="icmp">ICMP</option>
                <option value="icmpv6">ICMPv6</option>
                <option value="all">ALL</option>
              </select>
            </div>
            <div class="cp-field-group">
              <label for="fw-from-port">起始 / 结束端口</label>
              <div style="display: flex; gap: 6px;">
                <input id="fw-from-port" v-model.number="newRule.from_port" type="number" class="cp-input" min="-1" max="65535" />
                <input v-model.number="newRule.to_port" type="number" class="cp-input" min="-1" max="65535" aria-label="结束端口" />
              </div>
            </div>
            <div class="cp-field-group">
              <label for="fw-cidrs">IPv4 CIDR（逗号分隔）</label>
              <input id="fw-cidrs" v-model="newRule.cidrs" type="text" class="cp-input" placeholder="0.0.0.0/0" />
            </div>
            <div class="cp-field-group">
              <label for="fw-v6-cidrs">IPv6 CIDR（可选）</label>
              <div style="display: flex; gap: 6px;">
                <input id="fw-v6-cidrs" v-model="newRule.ipv6_cidrs" type="text" class="cp-input" placeholder="::/0" />
                <button type="button" class="cp-btn" @click="addFirewallRule">添加</button>
              </div>
            </div>
          </div>

          <div class="cp-row-actions" style="justify-content: flex-end;">
            <button
              type="button"
              class="cp-btn cp-btn-primary"
              :disabled="isReadonly || firewallBusy"
              data-testid="save-firewall-btn"
              @click="saveFirewall"
            >
              {{ firewallBusy ? '提交校验中…' : '保存防火墙并回读校验' }}
            </button>
          </div>
        </div>
      </section>

      <!-- Tab 4: 快照与磁盘 -->
      <section
        v-else-if="activeTab === 'storage'"
        class="cp-form-stack"
        role="tabpanel"
        data-testid="panel-storage"
      >
        <div class="cp-card">
          <div class="cp-compute-header" style="margin-bottom: 12px;">
            <h2 style="margin: 0; font-size: 18px;">关联快照 ({{ instanceSnapshots.length }})</h2>
            <div class="cp-row-actions">
              <button type="button" class="cp-btn cp-btn-sm cp-btn-primary" :disabled="isReadonly" @click="snapModalOpen = true">
                ＋ 创建手动快照
              </button>
              <RouterLink to="/snapshots" class="cp-btn cp-btn-sm">前往快照与定时策略</RouterLink>
            </div>
          </div>
          <div v-if="instanceSnapshots.length === 0" class="cp-empty-state">该实例暂无关联快照。</div>
          <div v-else class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr><th>快照名称</th><th>容量</th><th>状态</th><th>创建时间</th></tr>
              </thead>
              <tbody>
                <tr v-for="s in instanceSnapshots" :key="s.id">
                  <td><strong>{{ s.name }}</strong></td>
                  <td class="cp-num">{{ s.size_gb }} GB</td>
                  <td><span :class="snapshotStateMeta(s.state).badgeClass">{{ snapshotStateMeta(s.state).label }}</span></td>
                  <td class="cp-num">{{ formatUtcDateTime(s.created_at) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="cp-card">
          <div class="cp-compute-header" style="margin-bottom: 12px;">
            <h2 style="margin: 0; font-size: 18px;">关联磁盘 ({{ instanceDisks.length }})</h2>
            <RouterLink to="/disks" class="cp-btn cp-btn-sm">前往磁盘管理</RouterLink>
          </div>
          <div v-if="instanceDisks.length === 0" class="cp-empty-state">暂无挂载磁盘记录。</div>
          <div v-else class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr><th>磁盘名称</th><th>类型</th><th>容量</th><th>状态</th></tr>
              </thead>
              <tbody>
                <tr v-for="d in instanceDisks" :key="d.id">
                  <td><strong>{{ d.name }}</strong></td>
                  <td>{{ d.is_system_disk ? '系统盘' : '附加数据盘' }}</td>
                  <td class="cp-num">{{ d.size_gb }} GB</td>
                  <td>{{ d.state }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- Tab 5: 自动化 -->
      <section
        v-else-if="activeTab === 'automation'"
        class="cp-form-stack"
        role="tabpanel"
        data-testid="panel-automation"
      >
        <div class="cp-card">
          <div class="cp-compute-header" style="margin-bottom: 12px;">
            <h2 style="margin: 0; font-size: 18px;">待销毁倒计时与自动策略</h2>
            <div class="cp-row-actions">
              <RouterLink to="/automation/schedules" class="cp-btn cp-btn-sm">定时与到期</RouterLink>
              <RouterLink to="/automation/snapshot-policies" class="cp-btn cp-btn-sm">自动快照</RouterLink>
              <RouterLink to="/automation/ip-rotation" class="cp-btn cp-btn-sm">换 IP 策略</RouterLink>
              <RouterLink to="/automation/locks" class="cp-btn cp-btn-sm">维护锁</RouterLink>
            </div>
          </div>

          <h3 style="margin: 12px 0 8px; font-size: 15px;">待销毁倒计时</h3>
          <div v-if="instanceCountdowns.length === 0" class="cp-empty-inline">无待销毁倒计时。</div>
          <div v-else class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr><th>ID</th><th>触发路径</th><th>版本</th><th>状态</th><th>预计执行时间</th><th>操作</th></tr>
              </thead>
              <tbody>
                <tr v-for="cd in instanceCountdowns" :key="cd.id">
                  <td><code>{{ cd.id }}</code></td>
                  <td>{{ cd.trigger_path }}</td>
                  <td class="cp-num">v{{ cd.version }}</td>
                  <td><span :class="countdownStatusMeta(cd.status).badgeClass">{{ countdownStatusMeta(cd.status).label }}</span></td>
                  <td class="cp-num">{{ formatUtcDateTime(cd.execute_after) }}</td>
                  <td>
                    <div v-if="countdownStatusMeta(cd.status).active" class="cp-row-actions">
                      <button type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly" @click="openExtendCountdown(cd)">延后</button>
                      <button type="button" class="cp-btn cp-btn-sm cp-btn-warning" :disabled="isReadonly" @click="handleCancelCountdown(cd)">取消</button>
                    </div>
                    <span v-else>—</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="cp-grid-2" style="margin-top: 18px;">
            <div>
              <h3 style="margin: 0 0 8px; font-size: 15px;">自动快照策略 ({{ instanceSnapshotPolicies.length }})</h3>
              <div v-if="instanceSnapshotPolicies.length === 0" class="cp-empty-inline">暂无绑定的自动快照策略。</div>
              <ul v-else class="cp-policy-mini-list">
                <li v-for="sp in instanceSnapshotPolicies" :key="sp.id">
                  <code>{{ sp.cron_expr }}</code> ({{ sp.timezone }}) · 保留 {{ sp.retain_count }} 份 / {{ sp.retain_days }} 天 ·
                  <strong>{{ sp.enabled ? '启用' : '暂停' }}</strong>
                </li>
              </ul>
            </div>

            <div>
              <h3 style="margin: 0 0 8px; font-size: 15px;">实例级流量规则 ({{ instanceTrafficRules.length }})</h3>
              <div v-if="instanceTrafficRules.length === 0" class="cp-empty-inline">未绑定实例级流量规则（可前往流量管理查看全局/池规则）。</div>
              <ul v-else class="cp-policy-mini-list">
                <li v-for="tr in instanceTrafficRules" :key="tr.id">
                  <code>{{ tr.id }}</code> · {{ tr.action_mode }} · {{ tr.enabled ? '启用' : '暂停' }}
                </li>
              </ul>
            </div>
          </div>

          <div class="cp-grid-2" style="margin-top: 16px;">
            <div>
              <h3 style="margin: 0 0 8px; font-size: 15px;">定时与到期策略 ({{ instanceSchedules.length }})</h3>
              <div v-if="instanceSchedules.length === 0" class="cp-empty-inline">
                未查询到直接匹配该实例的定时规则，可<RouterLink to="/automation/schedules">查看全部定时策略</RouterLink>。
              </div>
              <ul v-else class="cp-policy-mini-list">
                <li v-for="sc in instanceSchedules" :key="sc.id">
                  <strong>{{ sc.name }}</strong> · {{ sc.kind }} · {{ sc.enabled ? '启用' : '暂停' }}
                </li>
              </ul>
            </div>

            <div>
              <h3 style="margin: 0 0 8px; font-size: 15px;">维护锁 / 人工停机锁 ({{ instanceMaintenanceLocks.length }})</h3>
              <div v-if="instanceMaintenanceLocks.length === 0" class="cp-empty-inline">
                当前无活跃维护锁；全局换 IP 策略 ({{ ipRotationPolicies.length }}) 可在<RouterLink to="/automation/ip-rotation">自动换 IP 页面</RouterLink>查看。
              </div>
              <ul v-else class="cp-policy-mini-list">
                <li v-for="ml in instanceMaintenanceLocks" :key="ml.id">
                  {{ lockTypeMeta(ml.lock_type === 'manual_stop' ? 'manual_stop' : 'maintenance').label }} · {{ ml.reason || ml.id }}
                </li>
              </ul>
            </div>
          </div>
        </div>
      </section>

      <!-- Tab 6: 操作记录 -->
      <section
        v-else-if="activeTab === 'logs'"
        class="cp-form-stack"
        role="tabpanel"
        data-testid="panel-logs"
      >
        <div class="cp-card">
          <div class="cp-compute-header" style="margin-bottom: 12px;">
            <h2 style="margin: 0; font-size: 18px;">异步任务记录</h2>
            <RouterLink to="/automation/jobs" class="cp-btn cp-btn-sm">
              查看全部任务 ↗
            </RouterLink>
          </div>
          <div v-if="combinedJobs.length === 0" class="cp-empty-state">暂无任务记录。</div>
          <div v-else class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>任务 ID</th>
                  <th>类型</th>
                  <th>状态</th>
                  <th>尝试次数</th>
                  <th>更新时间</th>
                  <th>错误说明</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="j in combinedJobs" :key="j.id">
                  <td>
                    <RouterLink :to="`/automation/jobs/${j.id}`"><code>{{ j.id }}</code></RouterLink>
                  </td>
                  <td>{{ jobLabel(j.job_type) }} (<code>{{ j.job_type }}</code>)</td>
                  <td><span :class="jobStatusMeta(j.status).badgeClass">{{ jobStatusMeta(j.status).label }}</span></td>
                  <td class="cp-num">{{ j.attempt_count }} / {{ j.max_attempts }}</td>
                  <td class="cp-num">{{ formatUtcDateTime(j.updated_at) }}</td>
                  <td>{{ j.error_message || '—' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="cp-card">
          <h2 style="margin: 0 0 10px; font-size: 18px;">换 IP 历史记录</h2>
          <div v-if="ipHistory.length === 0" class="cp-empty-inline">暂无换 IP 历史记录。</div>
          <div v-else class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>旧 IPv4</th>
                  <th>新 IPv4</th>
                  <th>结果</th>
                  <th>DNS 同步状态</th>
                  <th>原因</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="h in ipHistory" :key="h.id">
                  <td class="cp-num">{{ formatUtcDateTime(h.started_at) }}</td>
                  <td><code>{{ h.old_ipv4 || '—' }}</code></td>
                  <td><code>{{ h.new_ipv4 || '—' }}</code></td>
                  <td>{{ h.result }}</td>
                  <td>{{ h.dns_sync_status || '—' }}</td>
                  <td>{{ h.reason || '—' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="cp-card">
          <div class="cp-compute-header" style="margin-bottom: 10px;">
            <h2 style="margin: 0; font-size: 18px;">审计日志摘要</h2>
            <RouterLink to="/logs/audit" class="cp-btn cp-btn-sm">进入日志中心 ↗</RouterLink>
          </div>
          <div v-if="auditLogs.length === 0" class="cp-empty-inline">
            暂无关联审计日志，可进入日志中心查询完整记录。
          </div>
          <div v-else class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr><th>时间</th><th>主体</th><th>动作</th><th>结果</th><th>请求 ID</th></tr>
              </thead>
              <tbody>
                <tr v-for="log in auditLogs" :key="log.id">
                  <td class="cp-num">{{ formatUtcDateTime(log.occurred_at) }}</td>
                  <td>{{ log.auth_identity || log.actor_user_id || 'system' }}</td>
                  <td><code>{{ log.action }}</code></td>
                  <td>{{ log.result }}</td>
                  <td><code>{{ log.request_id }}</code></td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </template>

    <!-- SSH / Windows RDP Connect Drawer -->
    <InstanceConnectDrawer
      :open="connectOpen"
      :instance="instance"
      :is-readonly="isReadonly"
      :loading-access="loadingAccess"
      :access-details="accessDetails"
      :revealed-rdp="revealedRdp"
      :reveal-busy="revealBusy"
      @close="closeConnectDrawer"
      @refresh-access="fetchAccessDetails"
      @reveal-rdp="handleRevealRdp"
    />

    <!-- Edit Metadata Modal -->
    <ComputeModal :open="editMetaOpen" title="编辑实例别名与标签" @close="editMetaOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleSaveMeta">
        <div class="cp-field-group">
          <label for="meta-alias">面板别名</label>
          <input id="meta-alias" v-model="editMetaForm.alias" type="text" class="cp-input" required />
        </div>
        <div class="cp-field-group">
          <label for="meta-tags">标签（key=value 逗号分隔）</label>
          <input id="meta-tags" v-model="editMetaForm.tagsInput" type="text" class="cp-input" />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="editMetaOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="metaBusy">
            {{ metaBusy ? '保存中…' : '保存更改' }}
          </button>
        </div>
      </form>
    </ComputeModal>

    <!-- Quick Snapshot Modal -->
    <ComputeModal :open="snapModalOpen" title="创建实例手动快照" @close="snapModalOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleCreateSnapshot">
        <div class="cp-field-group">
          <label for="quick-snap-name">快照名称</label>
          <input id="quick-snap-name" v-model="snapName" type="text" class="cp-input" required placeholder="例如 pre-upgrade-snap" />
        </div>
        <p class="cp-field-help">快照产生独立云端存储费用，可在「快照与定时策略」页面恢复或清理。</p>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="snapModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="snapBusy">创建快照</button>
        </div>
      </form>
    </ComputeModal>

    <!-- Apply Policy Modal -->
    <ComputeModal :open="policyModalOpen" title="为实例应用流量策略" @close="policyModalOpen = false">
      <form class="cp-form-stack" @submit.prevent="policyModalOpen = false; runAction('apply_policy', { policy_id: selectedPolicyId })">
        <div class="cp-field-group">
          <label for="detail-policy-select">选择流量规则</label>
          <select id="detail-policy-select" v-model="selectedPolicyId" class="cp-select" required>
            <option value="" disabled>请选择…</option>
            <option v-for="r in trafficRules" :key="r.id" :value="r.id">
              {{ r.scope_type }} · {{ r.action_mode }} ({{ r.id }})
            </option>
          </select>
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="policyModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="!selectedPolicyId">确认应用</button>
        </div>
      </form>
    </ComputeModal>

    <!-- Extend Countdown Modal -->
    <ComputeModal :open="extendModalOpen" title="延后待销毁倒计时" @close="extendModalOpen = false">
      <form class="cp-form-stack" @submit.prevent="submitExtendCountdown">
        <div class="cp-field-group">
          <label for="extend-mins">延后分钟数</label>
          <input id="extend-mins" v-model.number="extendMinutes" type="number" min="5" max="10080" class="cp-input" required />
        </div>
        <div class="cp-field-group">
          <label for="extend-reason">延后说明（写入审计日志）</label>
          <input id="extend-reason" v-model="extendReason" type="text" class="cp-input" placeholder="例如 正在备份业务数据" />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="extendModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="extendBusy">确认延后</button>
        </div>
      </form>
    </ComputeModal>

    <!-- ConfirmDangerModal for Unmonitor / Destroy / Protection Unlock / Auto-Destroy -->
    <ConfirmDangerModal
      v-if="instance"
      :open="dangerOpen"
      :mode="dangerMode"
      :title="
        dangerActionKind === 'remove_monitoring'
          ? '仅移除监控（保留 AWS 云端实例）'
          : dangerActionKind === 'destroy'
            ? '永久销毁 AWS 云端实例（不可逆操作）'
            : dangerActionKind === 'unlock_protection'
              ? '解除实例销毁保护锁'
              : '授权实例允许自动销毁'
      "
      :resource-name="instance.alias"
      :resource-arn="instance.cloud_arn"
      :generation="instance.generation"
      :protection-locked="dangerActionKind === 'destroy' ? instance.protection_locked : false"
      :allow-destroy="dangerActionKind === 'destroy' ? allowDestroy : true"
      :impact-summary="
        dangerActionKind === 'unlock_protection'
          ? '解除保护锁后，实例将允许通过手动或自动化策略执行云端销毁。'
          : dangerActionKind === 'enable_auto_destroy'
            ? '授权自动销毁后，当实例触发流量或到期自动销毁策略时将被执行 DeleteInstance。'
            : undefined
      "
      :billing-notice="
        dangerActionKind === 'destroy'
          ? '销毁云端实例后将停止实例小时/月费，但未清理的静态 IPv4、附加磁盘或前置快照仍将持续产生 AWS 费用。'
          : undefined
      "
      :require-confirm-text="dangerActionKind === 'destroy'"
      :expected-confirm-text="instance.alias"
      :loading="dangerBusy"
      @close="dangerOpen = false"
      @request-reauth="auth.openReauthModal('完成安全重认证以执行高危操作')"
      @confirm="handleConfirmDanger"
    />
  </div>
</template>

<style scoped>
.cp-detail-os-icon {
  order: -1;
}

.cp-detail-identity-meta {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}

.cp-detail-state-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 10px;
  border-radius: 10px;
  font-size: 13px;
  font-weight: 600;
}

.cp-detail-state-pill.is-success {
  background: #dffbed;
  color: #006538;
}

.cp-detail-state-pill.is-neutral {
  background: #eff2f6;
  color: #374151;
}

.cp-detail-state-pill.is-warning {
  background: #fff5de;
  color: #8b4b00;
}

.cp-detail-state-pill.is-danger {
  background: #fff0f1;
  color: #b4232e;
}

.cp-detail-sep {
  color: var(--cp-border-decor, #d5dfe9);
}

.cp-detail-region {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 15px;
  color: var(--cp-text-muted, #526176);
  font-weight: 500;
}

.cp-more-actions-wrap {
  position: relative;
}

.cp-detail-more-menu {
  position: absolute;
  top: calc(100% + 6px);
  right: 0;
  min-width: 224px;
  z-index: 500;
}

.cp-menu-group-title {
  padding: 4px 10px 2px;
  font-size: 11px;
  font-weight: 700;
  color: var(--cp-text-muted, #526176);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}

.cp-dropdown-item--warning {
  color: var(--cp-warning, #8b4b00);
}

.cp-dropdown-item--warning:hover:not(:disabled) {
  background: var(--cp-warning-bg, #fff5de);
}

.cp-detail-alerts {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.cp-alert-flex {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
}

.cp-detail-overview-stack {
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.cp-detail-kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 16px;
}

.cp-detail-kpi-card {
  min-height: 112px;
  display: flex;
  align-items: center;
  gap: 16px;
}

.cp-detail-kpi-traffic {
  flex-direction: column;
  align-items: stretch;
  justify-content: center;
  gap: 10px;
}

.cp-kpi-top-row {
  display: flex;
  align-items: center;
  gap: 14px;
}

.cp-kpi-icon-badge {
  width: 52px;
  height: 52px;
  border-radius: 14px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.cp-kpi-icon-badge.is-mint {
  background: #dffbed;
  color: #006538;
}

.cp-kpi-icon-badge.is-purple {
  background: #eef0ff;
  color: #4f46e5;
}

.cp-kpi-icon-badge.is-peach {
  background: #fff2e5;
  color: #c2410c;
}

.cp-kpi-icon-badge.is-aqua {
  background: #e0f7fa;
  color: #007967;
}

.cp-kpi-body {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.cp-kpi-label {
  font-size: 13px;
  color: var(--cp-text-muted, #526176);
}

.cp-kpi-val {
  font-size: 22px;
  line-height: 28px;
  font-weight: 700;
  color: var(--cp-text, #080b0d);
}

.cp-kpi-progress-row {
  display: flex;
  align-items: center;
  gap: 10px;
}

.cp-kpi-track {
  flex: 1;
  height: 8px;
}

.cp-kpi-pct {
  font-size: 13px;
  font-weight: 600;
  color: var(--cp-text-secondary, #303b50);
}

.cp-detail-row2 {
  display: grid;
  grid-template-columns: minmax(0, 63fr) minmax(0, 37fr);
  gap: 20px;
  align-items: stretch;
}

.cp-detail-row3 {
  display: grid;
  grid-template-columns: minmax(0, 55fr) minmax(0, 45fr);
  gap: 20px;
  align-items: stretch;
}

.cp-detail-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  margin-bottom: 14px;
}

.cp-detail-range-select {
  width: auto;
  min-width: 112px;
  min-height: 36px;
  padding: 4px 10px;
  font-size: 14px;
}

.cp-info-rows {
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.cp-info-extended {
  margin-top: 14px;
  padding-top: 14px;
  border-top: 1px dashed var(--cp-border, #e3eaf0);
}

.cp-info-row {
  display: grid;
  grid-template-columns: 112px minmax(0, 1fr);
  gap: 12px;
  align-items: center;
}

.cp-info-row dt {
  font-size: 14px;
  color: var(--cp-text-muted, #526176);
}

.cp-info-row dd {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  color: var(--cp-text, #080b0d);
  overflow-wrap: anywhere;
}

.cp-info-copy-val {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.cp-inline-copy-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  border: 0;
  border-radius: 6px;
  background: transparent;
  color: var(--cp-text-muted, #526176);
  cursor: pointer;
}

.cp-inline-copy-btn:hover {
  background: var(--cp-surface-muted, #f4f6f9);
  color: var(--cp-primary, #005747);
}

.cp-protection-inline {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-weight: 700;
}

.cp-protection-inline.is-locked {
  color: var(--cp-success, #006538);
}

.cp-protection-inline.is-unlocked {
  color: var(--cp-warning, #8b4b00);
}

.cp-recent-jobs-list {
  margin: 0;
  padding: 0;
  list-style: none;
  display: flex;
  flex-direction: column;
}

.cp-recent-job-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto auto;
  align-items: center;
  gap: 12px;
  padding: 12px 0;
  border-bottom: 1px solid var(--cp-border, #e3eaf0);
}

.cp-recent-job-row:last-child {
  border-bottom: 0;
  padding-bottom: 0;
}

.cp-job-left {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.cp-job-icon-box {
  width: 32px;
  height: 32px;
  border-radius: 8px;
  background: var(--cp-surface-muted, #f4f6f9);
  color: var(--cp-text-secondary, #303b50);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.cp-job-name {
  font-size: 14px;
  font-weight: 600;
  color: var(--cp-text, #080b0d);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cp-job-time {
  font-size: 13px;
  color: var(--cp-text-muted, #526176);
  white-space: nowrap;
}

.cp-related-list {
  display: flex;
  flex-direction: column;
}

.cp-related-row {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 13px 4px;
  border: 0;
  border-bottom: 1px solid var(--cp-border, #e3eaf0);
  background: transparent;
  color: var(--cp-text, #080b0d);
  font-size: 14px;
  text-decoration: none;
  cursor: pointer;
  text-align: left;
}

.cp-related-row:last-child {
  border-bottom: 0;
}

.cp-related-row:hover {
  color: var(--cp-primary, #005747);
}

.cp-related-left {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  font-weight: 500;
}

.cp-related-right {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 600;
  color: var(--cp-text-secondary, #303b50);
}

.cp-empty-inline {
  padding: 14px 0;
  font-size: 14px;
  color: var(--cp-text-muted, #526176);
}

.cp-policy-mini-list {
  margin: 0;
  padding-left: 18px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 13px;
}

@media (max-width: 1279px) {
  .cp-detail-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .cp-detail-row2,
  .cp-detail-row3 {
    grid-template-columns: minmax(0, 1fr);
  }
}

@media (max-width: 1023px) {
  .cp-inline-copy-btn {
    min-width: 40px;
    min-height: 40px;
  }
}

@media (max-width: 767px) {
  .cp-inline-copy-btn {
    min-width: 44px;
    min-height: 44px;
  }
  .cp-detail-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
  }
  .cp-detail-kpi-card {
    flex-direction: column;
    align-items: flex-start;
    padding: 14px;
  }
  .cp-kpi-icon-badge {
    width: 38px;
    height: 38px;
  }
  .cp-kpi-val {
    font-size: 18px;
    line-height: 24px;
  }
  .cp-info-row {
    grid-template-columns: 92px minmax(0, 1fr);
  }
}
</style>
