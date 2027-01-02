<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ApiError, generateIdempotencyKey, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import OsIcon from '@/components/OsIcon.vue'
import { announceStatus, markDataFresh, subscribeSseEvents, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal, { type ConfirmDangerPayload } from '@/shell/ConfirmDangerModal.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import ComputeModal from '../components/ComputeModal.vue'
import InstanceCard from '../components/InstanceCard.vue'
import {
  getInstanceAddressInfo,
  getInstanceDisplayName,
  getInstanceRegionLabel,
  getInstanceStateMeta,
  getPrimaryLockBadge,
  getTrafficProgress,
  resolveInstanceSpecs,
} from '../components/instanceCard'
import { acquireComputeConfirmationToken, computeApi } from '../api'
import {
  downloadTextFile,
  formatBytes,
  formatMoney,
  formatTagsInput,
  isValidIpLiteral,
  jobStatusMeta,
  lockTypeMeta,
} from '../helpers'
import '../compute.css'

const VIEW_MODE_STORAGE_KEY = 'cp_instances_view_mode'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const isReadonly = computed(() => auth.isReadonly.value)
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const canWrite = computed(() => auth.canAccess(['super_admin', 'member']))

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const updatedAt = ref<string | null>(null)

const instances = ref<ApiSchemas['InstanceSummary'][]>([])
const bundles = ref<ApiSchemas['BundleCatalogItem'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta']>({
  limit: 50,
  next_cursor: null,
  has_more: false,
  total_count: 0,
  sort_by: 'created_at',
  sort_dir: 'desc',
})
const cursorHistory = ref<string[]>([])
const currentCursor = ref<string | undefined>(undefined)

const accounts = ref<ApiSchemas['CloudAccount'][]>([])
const users = ref<ApiSchemas['UserProfile'][]>([])
const myQuota = ref<ApiSchemas['UserQuota'] | null>(null)
const breakerLocks = ref<ApiSchemas['BreakerLock'][]>([])
const countdowns = ref<ApiSchemas['DestructionCountdown'][]>([])
const trafficRules = ref<ApiSchemas['TrafficRule'][]>([])

// View mode: default 'cards', remembered per login session without extra fetch
function readStoredViewMode(): 'cards' | 'table' {
  if (typeof window === 'undefined' || typeof window.sessionStorage === 'undefined') {
    return 'cards'
  }
  const saved = window.sessionStorage.getItem(VIEW_MODE_STORAGE_KEY)
  return saved === 'table' ? 'table' : 'cards'
}
const viewMode = ref<'cards' | 'table'>(readStoredViewMode())
const resultsContainerRef = ref<HTMLElement | null>(null)
const expandedMobileRowIds = ref<string[]>([])

const filters = reactive({
  account_id: '',
  region: '',
  state: '',
  ip: '',
  q: '',
  owner_user_id: '',
  tag: '',
  breaker_only: false,
  sort_by: 'created_at' as
    | 'created_at'
    | 'alias'
    | 'state'
    | 'region'
    | 'traffic_used_bytes'
    | 'expires_at',
  sort_dir: 'desc' as 'asc' | 'desc',
  limit: 50,
})
const searchInput = ref('')

// Popovers & panels
const quotaOpen = ref(false)
const quotaWrapRef = ref<HTMLElement | null>(null)
const moreFiltersOpen = ref(false)
const moreFiltersWrapRef = ref<HTMLElement | null>(null)
const batchMenuOpen = ref(false)
const batchMenuWrapRef = ref<HTMLElement | null>(null)

// Card / Table shared floating instance action menu
const activeMenuInstanceId = ref<string | null>(null)
const menuAnchorRect = ref<{ top: number; left: number; right: number; bottom: number } | null>(null)
const cardMenuRef = ref<HTMLElement | null>(null)

// Batch selection & preview
const selectedIds = ref<string[]>([])
const batchAction = ref<ApiSchemas['InstanceActionType']>('start')
const batchSequential = ref(false)
const batchPolicyId = ref('')
const batchPreviewOpen = ref(false)
const batchPreview = ref<ApiSchemas['BatchPreviewResponse'] | null>(null)
const batchPreviewStale = ref(false)
const batchBusy = ref(false)
const activeBatch = ref<ApiSchemas['BatchDetail'] | null>(null)
const selectionNotice = ref('')

// Quick snapshot & apply policy modals for single instance menu
const singleSnapOpen = ref(false)
const singleSnapTarget = ref<ApiSchemas['InstanceSummary'] | null>(null)
const singleSnapName = ref('')
const singleSnapBusy = ref(false)

const singlePolicyOpen = ref(false)
const singlePolicyTarget = ref<ApiSchemas['InstanceSummary'] | null>(null)
const singlePolicyId = ref('')

// Single-instance or batch danger modal
const dangerOpen = ref(false)
const dangerMode = ref<'remove_monitoring' | 'destroy'>('remove_monitoring')
const dangerScope = ref<'single' | 'batch'>('single')
const dangerTargetInstance = ref<ApiSchemas['InstanceSummary'] | null>(null)
const dangerBusy = ref(false)

let unsubSse: (() => void) | null = null

const bundleById = computed(() => {
  const map = new Map<string, ApiSchemas['BundleCatalogItem']>()
  for (const b of bundles.value) {
    map.set(b.bundle_id, b)
  }
  return map
})

const activeBreakerByInstance = computed(() => {
  const map = new Map<string, ApiSchemas['BreakerLock']>()
  for (const b of breakerLocks.value) {
    if (b.status !== 'clear' && b.status !== 'released') {
      map.set(b.instance_id, b)
    }
  }
  return map
})

const activeCountdownByInstance = computed(() => {
  const map = new Map<string, ApiSchemas['DestructionCountdown']>()
  for (const c of countdowns.value) {
    if (c.status !== 'cancelled' && c.status !== 'completed') {
      map.set(c.instance_id, c)
    }
  }
  return map
})

const hasLocalPageFilter = computed(
  () => Boolean(filters.tag.trim()) || Boolean(filters.breaker_only),
)

const filteredInstances = computed(() => {
  const tagNeedle = filters.tag.trim().toLowerCase()
  return instances.value.filter((inst) => {
    if (filters.breaker_only) {
      const hasBreaker =
        inst.active_lock_types.includes('breaker') || activeBreakerByInstance.value.has(inst.id)
      if (!hasBreaker) return false
    }
    if (tagNeedle) {
      const tagStr = formatTagsInput(inst.tags).toLowerCase()
      if (!tagStr.includes(tagNeedle)) return false
    }
    return true
  })
})

const selectedInstances = computed(() =>
  filteredInstances.value.filter((i) => selectedIds.value.includes(i.id)),
)

const visibleInstanceIds = computed(() => filteredInstances.value.map((i) => i.id))

watch(visibleInstanceIds, (visibleIds) => {
  if (selectedIds.value.length === 0) return
  const visibleSet = new Set(visibleIds)
  const pruned = selectedIds.value.filter((id) => visibleSet.has(id))
  if (pruned.length !== selectedIds.value.length) {
    selectedIds.value = pruned
    selectionNotice.value =
      pruned.length > 0
        ? `本页筛选已更新，已保留当前可见的 ${pruned.length} 项选择。`
        : '本页筛选已更新，已清除不在当前可见列表中的选择。'
    announceStatus(selectionNotice.value, 'polite')
  }
})

const allVisibleSelected = computed(
  () =>
    filteredInstances.value.length > 0 &&
    filteredInstances.value.every((i) => selectedIds.value.includes(i.id)),
)

const someVisibleSelected = computed(
  () =>
    filteredInstances.value.some((i) => selectedIds.value.includes(i.id)) &&
    !allVisibleSelected.value,
)

// Counts & scope semantics (§5.1.3)
const hasFullUnfilteredPage = computed(
  () =>
    !currentCursor.value &&
    !pagination.value.has_more &&
    !filters.account_id &&
    !filters.region &&
    !filters.state &&
    !filters.ip.trim() &&
    !filters.q.trim() &&
    !filters.owner_user_id &&
    !filters.tag.trim(),
)

const pillCounts = computed(() => {
  if (!hasFullUnfilteredPage.value) {
    return {
      all:
        !hasLocalPageFilter.value &&
        !filters.state &&
        pagination.value.total_count !== null &&
        pagination.value.total_count !== undefined
          ? pagination.value.total_count
          : null,
      running: null as number | null,
      stopped: null as number | null,
      breaker: null as number | null,
    }
  }
  let running = 0
  let stopped = 0
  let breaker = 0
  for (const inst of instances.value) {
    if (inst.state === 'running') running++
    if (inst.state === 'stopped') stopped++
    if (inst.active_lock_types.includes('breaker') || activeBreakerByInstance.value.has(inst.id)) {
      breaker++
    }
  }
  return {
    all: pagination.value.total_count ?? instances.value.length,
    running,
    stopped,
    breaker,
  }
})

const headerCount = computed(() => {
  if (hasLocalPageFilter.value) {
    return `${filteredInstances.value.length}/${instances.value.length}`
  }
  if (pagination.value.total_count !== null && pagination.value.total_count !== undefined) {
    return pagination.value.total_count
  }
  return `本页 ${instances.value.length}`
})

const paginationScopeText = computed(() => {
  if (hasLocalPageFilter.value) {
    return `本页匹配 ${filteredInstances.value.length} / ${instances.value.length} 台（已启用本页筛选）`
  }
  if (pagination.value.total_count !== null && pagination.value.total_count !== undefined) {
    return `共 ${pagination.value.total_count} 台服务器`
  }
  return `本页 ${instances.value.length} 台服务器`
})

const currentPageNumber = computed(() => cursorHistory.value.length + 1)

const regionOptions = computed(() => {
  const set = new Set<string>()
  for (const inst of instances.value) {
    if (inst.region) set.add(inst.region)
  }
  for (const r of myQuota.value?.allowed_regions ?? []) {
    set.add(r)
  }
  return Array.from(set).sort()
})

const hasActiveAnyFilter = computed(() =>
  Boolean(
    filters.account_id ||
      filters.region ||
      filters.state ||
      filters.ip.trim() ||
      filters.q.trim() ||
      filters.owner_user_id ||
      filters.tag.trim() ||
      filters.breaker_only,
  ),
)

const activeMenuInstance = computed(() =>
  activeMenuInstanceId.value
    ? filteredInstances.value.find((i) => i.id === activeMenuInstanceId.value) ?? null
    : null,
)

const menuStyle = computed(() => {
  if (!menuAnchorRect.value || typeof window === 'undefined') return {}
  const menuWidth = 228
  const vw = window.innerWidth
  const vh = window.innerHeight
  const left = Math.max(12, Math.min(menuAnchorRect.value.right - menuWidth, vw - menuWidth - 12))
  const preferTop = menuAnchorRect.value.bottom + 6
  const top = preferTop + 340 > vh ? Math.max(12, menuAnchorRect.value.top - 340) : preferTop
  return {
    position: 'fixed' as const,
    top: `${top}px`,
    left: `${left}px`,
    width: `${menuWidth}px`,
    zIndex: 700,
  }
})

const batchDestroyAnyLocked = computed(() =>
  selectedInstances.value.some((i) => i.protection_locked),
)

const dangerAllowDestroy = computed(() => {
  if (myQuota.value && myQuota.value.allow_destroy === false) {
    return false
  }
  return true
})

function applyInitialQueryParams() {
  const qState = typeof route.query.state === 'string' ? route.query.state : ''
  if (qState) filters.state = qState
  const qAccount = typeof route.query.account_id === 'string' ? route.query.account_id : ''
  if (qAccount) filters.account_id = qAccount
  const qRegion = typeof route.query.region === 'string' ? route.query.region : ''
  if (qRegion) filters.region = qRegion
  const qSearch = typeof route.query.q === 'string' ? route.query.q : ''
  const qIp = typeof route.query.ip === 'string' ? route.query.ip : ''
  if (qIp) {
    filters.ip = qIp
    searchInput.value = qIp
  } else if (qSearch) {
    filters.q = qSearch
    searchInput.value = qSearch
  }
  if (route.query.breaker_only === 'true' || route.query.breaker_only === '1') {
    filters.breaker_only = true
  }
}

async function loadAuxiliaryContext() {
  const tasks: Promise<void>[] = []
  tasks.push(
    computeApi
      .listBundles()
      .then((res) => {
        bundles.value = res
      })
      .catch(() => {}),
  )
  tasks.push(
    computeApi
      .listAccounts({ limit: 100 })
      .then((res) => {
        accounts.value = res.items
      })
      .catch(() => {}),
  )
  tasks.push(
    computeApi
      .getMyQuotas()
      .then((q) => {
        myQuota.value = q
      })
      .catch(() => {}),
  )
  tasks.push(
    computeApi
      .listBreakerLocks({ limit: 100 })
      .then((res) => {
        breakerLocks.value = res.items
      })
      .catch(() => {}),
  )
  tasks.push(
    computeApi
      .listDestructionCountdowns({ limit: 100 })
      .then((res) => {
        countdowns.value = res.items
      })
      .catch(() => {}),
  )
  tasks.push(
    computeApi
      .listTrafficRules({ limit: 100 })
      .then((res) => {
        trafficRules.value = res.items
      })
      .catch(() => {}),
  )
  if (isSuperAdmin.value) {
    tasks.push(
      computeApi
        .listUsers({ limit: 100 })
        .then((res) => {
          users.value = res.items
        })
        .catch(() => {}),
    )
  }
  await Promise.all(tasks)
}

async function loadInstances(cursor?: string, isManualRefresh = false) {
  if (isManualRefresh) refreshing.value = true
  else loading.value = true
  localError.value = null
  try {
    const prevSelectedCount = selectedIds.value.length
    const res = await computeApi.listInstances({
      limit: filters.limit,
      cursor,
      sort_by: filters.sort_by,
      sort_dir: filters.sort_dir,
      account_id: filters.account_id || undefined,
      region: filters.region || undefined,
      state: filters.state || undefined,
      ip: filters.ip.trim() || undefined,
      q: filters.q.trim() || undefined,
      owner_user_id: isSuperAdmin.value && filters.owner_user_id ? filters.owner_user_id : undefined,
    })
    instances.value = res.items
    pagination.value = res.pagination
    currentCursor.value = cursor
    const nextSelected = selectedIds.value.filter((id) => res.items.some((i) => i.id === id))
    if (prevSelectedCount > 0 && nextSelected.length !== prevSelectedCount) {
      selectionNotice.value = `列表范围已更新，已保留当前页可见的 ${nextSelected.length} 项选择。`
    } else {
      selectionNotice.value = ''
    }
    selectedIds.value = nextSelected
    const ts = new Date().toISOString()
    updatedAt.value = ts
    markDataFresh(ts)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
    refreshing.value = false
  }
}

function handleSearchSubmit() {
  const val = searchInput.value.trim()
  if (!val) {
    filters.ip = ''
    filters.q = ''
  } else if (isValidIpLiteral(val)) {
    filters.ip = val
    filters.q = ''
  } else {
    filters.q = val
    filters.ip = ''
  }
  void applyFilters()
}

function clearSearch() {
  searchInput.value = ''
  filters.ip = ''
  filters.q = ''
  void applyFilters()
}

async function selectStatusPill(kind: 'all' | 'running' | 'stopped' | 'breaker') {
  if (kind === 'all') {
    const needFetch = Boolean(filters.state)
    filters.state = ''
    filters.breaker_only = false
    if (needFetch) {
      await applyFilters()
    }
    return
  }
  if (kind === 'breaker') {
    filters.breaker_only = !filters.breaker_only
    return
  }
  filters.breaker_only = false
  filters.state = filters.state === kind ? '' : kind
  await applyFilters()
}

async function switchViewMode(nextMode: 'cards' | 'table') {
  if (viewMode.value === nextMode) return
  let anchorId: string | null = null
  if (resultsContainerRef.value && typeof window !== 'undefined') {
    const candidates = resultsContainerRef.value.querySelectorAll<HTMLElement>('[data-instance-id]')
    for (const el of candidates) {
      const rect = el.getBoundingClientRect()
      if (rect.bottom >= 0 && rect.top <= window.innerHeight) {
        anchorId = el.getAttribute('data-instance-id')
        break
      }
    }
  }
  viewMode.value = nextMode
  if (typeof window !== 'undefined' && typeof window.sessionStorage !== 'undefined') {
    window.sessionStorage.setItem(VIEW_MODE_STORAGE_KEY, nextMode)
  }
  await nextTick()
  if (anchorId && resultsContainerRef.value) {
    const target = resultsContainerRef.value.querySelector<HTMLElement>(
      `[data-instance-id="${anchorId}"]`,
    )
    target?.scrollIntoView?.({ block: 'nearest' })
  }
}

async function applyFilters() {
  moreFiltersOpen.value = false
  cursorHistory.value = []
  await loadInstances(undefined, true)
}

async function resetFilters() {
  filters.account_id = ''
  filters.region = ''
  filters.state = ''
  filters.ip = ''
  filters.q = ''
  filters.owner_user_id = ''
  filters.tag = ''
  filters.breaker_only = false
  searchInput.value = ''
  moreFiltersOpen.value = false
  cursorHistory.value = []
  await loadInstances(undefined, true)
}

function toggleSortDir() {
  filters.sort_dir = filters.sort_dir === 'desc' ? 'asc' : 'desc'
  void applyFilters()
}

async function goNextPage() {
  if (!pagination.value.has_more || !pagination.value.next_cursor) return
  if (currentCursor.value) {
    cursorHistory.value.push(currentCursor.value)
  } else {
    cursorHistory.value.push('')
  }
  await loadInstances(pagination.value.next_cursor, true)
}

async function goPrevPage() {
  if (cursorHistory.value.length === 0) return
  const prev = cursorHistory.value.pop()
  await loadInstances(prev || undefined, true)
}

function toggleSelectAll(checked: boolean) {
  if (checked) {
    selectedIds.value = filteredInstances.value.map((i) => i.id)
  } else {
    selectedIds.value = []
  }
  selectionNotice.value = ''
}

function toggleSelectOne(id: string, checked?: boolean) {
  const isCurrentlySelected = selectedIds.value.includes(id)
  const shouldSelect = checked !== undefined ? checked : !isCurrentlySelected
  if (shouldSelect) {
    if (!isCurrentlySelected) selectedIds.value = [...selectedIds.value, id]
  } else {
    selectedIds.value = selectedIds.value.filter((item) => item !== id)
  }
  selectionNotice.value = ''
}

function toggleMobileExpandRow(id: string) {
  if (expandedMobileRowIds.value.includes(id)) {
    expandedMobileRowIds.value = expandedMobileRowIds.value.filter((x) => x !== id)
  } else {
    expandedMobileRowIds.value = [...expandedMobileRowIds.value, id]
  }
}

function openInstanceMenu(id: string, anchor?: HTMLElement | null) {
  if (activeMenuInstanceId.value === id) {
    activeMenuInstanceId.value = null
    return
  }
  activeMenuInstanceId.value = id
  if (anchor && typeof anchor.getBoundingClientRect === 'function') {
    const r = anchor.getBoundingClientRect()
    menuAnchorRect.value = { top: r.top, left: r.left, right: r.right, bottom: r.bottom }
  } else {
    menuAnchorRect.value = { top: 120, left: 120, right: 340, bottom: 150 }
  }
}

function closeInstanceMenu() {
  activeMenuInstanceId.value = null
}

function handleCardActionEvent(payload: { id: string; action: string }) {
  if (payload.action === 'inspect-countdown') {
    activeMenuInstanceId.value = null
    void router.push({ path: '/traffic/countdowns', query: { instance_id: payload.id } })
  }
}

function actionLabel(action: ApiSchemas['InstanceActionType']): string {
  const map: Record<ApiSchemas['InstanceActionType'], string> = {
    start: '开机',
    stop: '关机',
    reboot: '重启',
    refresh: '刷新云端状态',
    rotate_ip: '更换公网 IP',
    snapshot: '创建快照',
    apply_policy: '应用流量策略',
    remove_monitoring: '仅移除监控（保留 AWS 实例）',
    re_monitor: '重新纳管监控',
    destroy: '永久销毁 AWS 云端实例',
  }
  return map[action] || action
}

function isRotateIpDisabled(inst: ApiSchemas['InstanceSummary']): boolean {
  return isReadonly.value || inst.is_static_ip || inst.ip_address_type === 'ipv6'
}

function isStartDisabled(inst: ApiSchemas['InstanceSummary']): boolean {
  return (
    isReadonly.value ||
    inst.active_lock_types.includes('breaker') ||
    activeBreakerByInstance.value.has(inst.id)
  )
}

async function runSingleAction(
  inst: ApiSchemas['InstanceSummary'],
  action: ApiSchemas['InstanceActionType'],
) {
  closeInstanceMenu()
  if (isReadonly.value) return
  if (action === 'remove_monitoring') {
    dangerScope.value = 'single'
    dangerMode.value = 'remove_monitoring'
    dangerTargetInstance.value = inst
    dangerOpen.value = true
    return
  }
  if (action === 'destroy') {
    dangerScope.value = 'single'
    dangerMode.value = 'destroy'
    dangerTargetInstance.value = inst
    dangerOpen.value = true
    return
  }
  if (action === 'snapshot') {
    singleSnapTarget.value = inst
    singleSnapName.value = `${inst.alias || inst.cloud_name}-snap`
    singleSnapOpen.value = true
    return
  }
  if (action === 'apply_policy') {
    singlePolicyTarget.value = inst
    singlePolicyId.value = trafficRules.value[0]?.id || ''
    singlePolicyOpen.value = true
    return
  }

  localError.value = null
  try {
    const res = await computeApi.executeInstanceAction(
      inst.id,
      {
        action,
        expected_generation: inst.generation,
        snapshot_before_destroy: false,
        cleanup_dns: false,
        cleanup_static_ip: false,
      },
      { idempotencyKey: generateIdempotencyKey() },
    )
    notice.value = `已提交「${getInstanceDisplayName(inst)}」${actionLabel(action)}任务（${res.job_id || res.status_url}）。`
    announceStatus(notice.value, 'polite')
    await loadInstances(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function submitSingleSnapshot() {
  if (!singleSnapTarget.value || !singleSnapName.value.trim() || isReadonly.value) return
  singleSnapBusy.value = true
  localError.value = null
  try {
    const res = await computeApi.createSnapshot({
      instance_id: singleSnapTarget.value.id,
      name: singleSnapName.value.trim(),
    })
    singleSnapOpen.value = false
    notice.value = `已提交「${getInstanceDisplayName(singleSnapTarget.value)}」手动快照任务（${res.job_id || 'accepted'}）。`
    await loadInstances(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    singleSnapBusy.value = false
  }
}

async function submitSinglePolicy() {
  if (!singlePolicyTarget.value || !singlePolicyId.value || isReadonly.value) return
  const inst = singlePolicyTarget.value
  singlePolicyOpen.value = false
  localError.value = null
  try {
    const res = await computeApi.executeInstanceAction(
      inst.id,
      {
        action: 'apply_policy',
        expected_generation: inst.generation,
        policy_id: singlePolicyId.value,
        snapshot_before_destroy: false,
        cleanup_dns: false,
        cleanup_static_ip: false,
      },
      { idempotencyKey: generateIdempotencyKey() },
    )
    notice.value = `已为「${getInstanceDisplayName(inst)}」应用流量策略（${res.job_id || 'accepted'}）。`
    await loadInstances(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function openBatchPreview(explicitAction?: ApiSchemas['InstanceActionType']) {
  const targetIds = selectedInstances.value.map((i) => i.id)
  if (isReadonly.value || targetIds.length === 0) return
  if (explicitAction) {
    batchAction.value = explicitAction
  }
  batchMenuOpen.value = false
  localError.value = null
  batchBusy.value = true
  try {
    const params: Record<string, unknown> = {}
    if (batchAction.value === 'apply_policy' && batchPolicyId.value) {
      params.policy_id = batchPolicyId.value
    }
    batchPreview.value = await computeApi.previewBatch({
      action: batchAction.value,
      instance_ids: targetIds,
      params,
      sequential: batchSequential.value,
    })
    batchPreviewStale.value = false
    batchPreviewOpen.value = true
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    batchBusy.value = false
  }
}

async function proceedFromBatchPreview() {
  if (isReadonly.value || selectedInstances.value.length === 0 || batchPreviewStale.value) return
  if (batchAction.value === 'remove_monitoring') {
    batchPreviewOpen.value = false
    dangerScope.value = 'batch'
    dangerMode.value = 'remove_monitoring'
    dangerTargetInstance.value = null
    dangerOpen.value = true
    return
  }
  if (batchAction.value === 'destroy') {
    batchPreviewOpen.value = false
    dangerScope.value = 'batch'
    dangerMode.value = 'destroy'
    dangerTargetInstance.value = null
    dangerOpen.value = true
    return
  }
  await executeBatchRequest()
}

async function executeBatchRequest(opts?: {
  confirmationToken?: string
  params?: Record<string, unknown>
}) {
  const targetIds = selectedInstances.value.map((i) => i.id)
  if (isReadonly.value || targetIds.length === 0) return
  batchBusy.value = true
  localError.value = null
  try {
    const params = opts?.params ?? {}
    if (batchAction.value === 'apply_policy' && batchPolicyId.value) {
      params.policy_id = batchPolicyId.value
    }
    const res = await computeApi.createBatch(
      {
        action: batchAction.value,
        instance_ids: targetIds,
        params,
        sequential: batchSequential.value,
      },
      {
        confirmationToken: opts?.confirmationToken,
        idempotencyKey: generateIdempotencyKey(),
      },
    )
    batchPreviewOpen.value = false
    dangerOpen.value = false
    notice.value = `批量操作「${actionLabel(batchAction.value)}」已受理（批次 ID: ${res.batch_id || res.job_id || 'queued'}）。`
    announceStatus(notice.value, 'polite')
    if (res.batch_id) {
      await fetchBatchDetail(res.batch_id)
    }
    await loadInstances(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    batchBusy.value = false
  }
}

async function fetchBatchDetail(batchId: string) {
  try {
    activeBatch.value = await computeApi.getBatch(batchId)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function handleCancelBatchPending() {
  if (!activeBatch.value || isReadonly.value) return
  localError.value = null
  try {
    activeBatch.value = await computeApi.cancelBatchPending(activeBatch.value.id)
    notice.value = `已取消批次 ${activeBatch.value.id} 中未开始的子任务。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function handleRetryBatchFailed() {
  if (!activeBatch.value || isReadonly.value) return
  localError.value = null
  try {
    const res = await computeApi.retryBatchFailed(activeBatch.value.id)
    notice.value = `已重新提交失败子任务重试（${res.batch_id || activeBatch.value.id}）。`
    await fetchBatchDetail(res.batch_id || activeBatch.value.id)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function handleExportBatch(format: 'json' | 'csv') {
  if (!activeBatch.value) return
  localError.value = null
  try {
    const data = await computeApi.exportBatchResults(activeBatch.value.id, format)
    const content = typeof data === 'string' ? data : JSON.stringify(data, null, 2)
    downloadTextFile(
      `batch-${activeBatch.value.id}.${format}`,
      content,
      format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json;charset=utf-8',
    )
    notice.value = `已导出脱敏批次结果（${format.toUpperCase()}）。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function handleConfirmDanger(payload: ConfirmDangerPayload) {
  dangerBusy.value = true
  localError.value = null
  try {
    if (dangerScope.value === 'single' && dangerTargetInstance.value) {
      const inst = dangerTargetInstance.value
      if (payload.mode === 'remove_monitoring') {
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
      } else {
        let cleanupDiskIds: string[] = []
        if (payload.cleanupAttachedDisks) {
          const disksRes = await computeApi
            .listDisks({ limit: 100 })
            .catch(() => ({ items: [] as ApiSchemas['DiskItem'][] }))
          cleanupDiskIds = disksRes.items
            .filter((d) => d.attached_instance_id === inst.id)
            .map((d) => d.id)
        }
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
            {
              resource_type: 'instance',
              resource_id: inst.id,
              generation: inst.generation,
            },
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
          {
            confirmationToken: token,
            idempotencyKey: generateIdempotencyKey(),
          },
        )
        dangerOpen.value = false
        notice.value = `已提交「${inst.alias}」永久销毁任务（${res.job_id || 'accepted'}）。`
        announceStatus(notice.value, 'assertive')
      }
      await loadInstances(currentCursor.value, true)
    } else if (dangerScope.value === 'batch') {
      if (payload.mode === 'remove_monitoring') {
        await executeBatchRequest({
          params: {
            cleanup_dns: payload.dnsPolicy === 'cleanup',
          },
        })
      } else {
        const batchParams = {
          snapshot_before_destroy: payload.createSnapshotFirst,
          cleanup_dns: payload.cleanupManagedDns,
          cleanup_static_ip: payload.cleanupStaticIp,
          cleanup_attached_disks: payload.cleanupAttachedDisks,
        }
        const token = await acquireComputeConfirmationToken({
          action: 'destroy',
          actionLabel: `批量永久销毁 ${selectedInstances.value.length} 台云端实例`,
          resources: selectedInstances.value.map((inst) => ({
            resource_type: 'instance',
            resource_id: inst.id,
            generation: inst.generation,
          })),
          params: {
            action: 'destroy',
            params: batchParams,
            sequential: batchSequential.value,
          },
        })
        if (!token) {
          dangerBusy.value = false
          return
        }
        await executeBatchRequest({
          confirmationToken: token,
          params: batchParams,
        })
      }
    }
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    dangerBusy.value = false
  }
}

// Stale preview invalidation whenever selection or batch params change
watch(
  [selectedIds, batchAction, batchSequential, batchPolicyId],
  () => {
    if (batchPreview.value) {
      batchPreviewStale.value = true
      batchPreview.value = null
    }
  },
  { deep: true },
)

function handleDocumentClick(ev: MouseEvent) {
  const target = ev.target as Node
  if (quotaOpen.value && quotaWrapRef.value && !quotaWrapRef.value.contains(target)) {
    quotaOpen.value = false
  }
  if (moreFiltersOpen.value && moreFiltersWrapRef.value && !moreFiltersWrapRef.value.contains(target)) {
    moreFiltersOpen.value = false
  }
  if (batchMenuOpen.value && batchMenuWrapRef.value && !batchMenuWrapRef.value.contains(target)) {
    batchMenuOpen.value = false
  }
  if (activeMenuInstanceId.value && cardMenuRef.value && !cardMenuRef.value.contains(target)) {
    activeMenuInstanceId.value = null
  }
}

function handleDocumentKeydown(ev: KeyboardEvent) {
  if (ev.key === 'Escape') {
    quotaOpen.value = false
    moreFiltersOpen.value = false
    batchMenuOpen.value = false
    activeMenuInstanceId.value = null
  }
}

onMounted(async () => {
  applyInitialQueryParams()
  if (typeof document !== 'undefined') {
    document.addEventListener('click', handleDocumentClick)
    document.addEventListener('keydown', handleDocumentKeydown)
  }
  await Promise.all([loadAuxiliaryContext(), loadInstances()])
  unsubSse = subscribeSseEvents((ev) => {
    if (
      ev.event_type.startsWith('instance.') ||
      ev.event_type === 'traffic.breaker_updated' ||
      ev.event_type === 'countdown.updated'
    ) {
      void loadInstances(currentCursor.value, true)
    }
    if (ev.event_type.startsWith('batch.') && activeBatch.value) {
      void fetchBatchDetail(activeBatch.value.id)
    }
  })
})

onBeforeUnmount(() => {
  unsubSse?.()
  if (typeof document !== 'undefined') {
    document.removeEventListener('click', handleDocumentClick)
    document.removeEventListener('keydown', handleDocumentKeydown)
  }
})
</script>

<template>
  <div class="cp-page cp-compute-page" data-testid="instances-view">
    <PageHeader
      title="服务器"
      :count="headerCount"
      count-label="服务器数量"
      show-bell-link
    >
      <template #badge>
        <div v-if="myQuota" ref="quotaWrapRef" class="cp-quota-pop-wrap">
          <button
            type="button"
            class="cp-quota-chip-btn"
            :aria-expanded="quotaOpen"
            aria-haspopup="dialog"
            data-testid="quota-summary-toggle"
            @click.stop="quotaOpen = !quotaOpen"
          >
            <span>配额 {{ myQuota.instances.used }}/{{ myQuota.instances.limit }}</span>
            <CpIcon name="chevron-down" :size="14" />
          </button>

          <div
            v-show="quotaOpen"
            class="cp-quota-popover"
            role="dialog"
            aria-label="当前配额与额度摘要"
            data-testid="instances-quota-banner"
          >
            <div class="cp-quota-pop-head">
              <strong>当前配额与权限摘要</strong>
              <RouterLink to="/settings/quotas" class="cp-quota-link" @click="quotaOpen = false">
                查看完整配额 ↗
              </RouterLink>
            </div>
            <dl class="cp-quota-grid">
              <div>
                <dt>实例配额</dt>
                <dd class="cp-num">
                  已用 {{ myQuota.instances.used }} / 预留 {{ myQuota.instances.reserved }} / 上限 {{ myQuota.instances.limit }}（剩余 {{ myQuota.instances.remaining }}）
                </dd>
              </div>
              <div>
                <dt>今日创建剩余</dt>
                <dd class="cp-num">{{ myQuota.daily_creates.remaining }} / {{ myQuota.daily_creates.limit }}</dd>
              </div>
              <div>
                <dt>月流量配额剩余</dt>
                <dd class="cp-num">{{ formatBytes(myQuota.monthly_traffic_bytes.remaining) }}</dd>
              </div>
              <div v-if="myQuota.monthly_budget">
                <dt>月预算上限</dt>
                <dd class="cp-num">{{ formatMoney(myQuota.monthly_budget) }}</dd>
              </div>
              <div>
                <dt>销毁权限</dt>
                <dd>{{ myQuota.allow_destroy ? '允许（受保护锁与重认证约束）' : '已禁止销毁' }}</dd>
              </div>
            </dl>
          </div>
        </div>
      </template>

      <template #actions>
        <button
          type="button"
          class="cp-btn cp-btn-icon cp-inst-refresh-btn"
          :class="{ 'is-spinning': refreshing }"
          :disabled="refreshing"
          aria-label="刷新服务器列表"
          title="刷新服务器列表"
          data-testid="refresh-instances-btn"
          @click="loadInstances(currentCursor, true)"
        >
          <CpIcon name="refresh" :size="20" />
        </button>

        <DisabledActionHint
          id="create-instance-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, title, disabled }">
            <RouterLink
              v-if="!disabled"
              to="/instances/create"
              class="cp-btn cp-btn-primary cp-btn-hero cp-inst-create-btn"
              aria-label="创建服务器"
              data-testid="create-instance-link"
            >
              <CpIcon name="plus" :size="18" />
              <span class="cp-inst-create-label">创建服务器</span>
            </RouterLink>
            <button
              v-else
              type="button"
              class="cp-btn cp-btn-primary cp-btn-hero cp-inst-create-btn"
              disabled
              :aria-describedby="describedBy"
              :title="title"
              aria-label="创建服务器"
              data-testid="create-instance-disabled-btn"
            >
              <CpIcon name="plus" :size="18" />
              <span class="cp-inst-create-label">创建服务器</span>
            </button>
          </template>
        </DisabledActionHint>
      </template>
    </PageHeader>

    <ErrorBanner
      :error="localError"
      :allow-retry="Boolean(localError?.retryable)"
      @retry="loadInstances(currentCursor, true)"
      @dismiss="localError = null"
    />

    <div
      v-if="notice"
      class="cp-notice-box cp-notice-success"
      role="status"
      aria-live="polite"
      data-testid="instances-notice"
    >
      {{ notice }}
    </div>

    <!-- Status Pills Row & Segmented View Switcher -->
    <div class="cp-inst-status-row">
      <div class="cp-filter-pills" role="group" aria-label="状态快捷筛选">
        <button
          type="button"
          class="cp-filter-pill"
          :class="{ 'is-active': !filters.state && !filters.breaker_only }"
          :aria-pressed="!filters.state && !filters.breaker_only"
          data-testid="pill-all"
          @click="selectStatusPill('all')"
        >
          <span>全部</span>
          <span v-if="pillCounts.all !== null" class="cp-pill-num cp-num">{{ pillCounts.all }}</span>
        </button>

        <button
          type="button"
          class="cp-filter-pill"
          :class="{ 'is-active': filters.state === 'running' && !filters.breaker_only }"
          :aria-pressed="filters.state === 'running' && !filters.breaker_only"
          data-testid="pill-running"
          @click="selectStatusPill('running')"
        >
          <span class="cp-status-dot cp-status-dot--success" aria-hidden="true" />
          <span>运行中</span>
          <span v-if="pillCounts.running !== null" class="cp-pill-num cp-num">{{ pillCounts.running }}</span>
        </button>

        <button
          type="button"
          class="cp-filter-pill"
          :class="{ 'is-active': filters.state === 'stopped' && !filters.breaker_only }"
          :aria-pressed="filters.state === 'stopped' && !filters.breaker_only"
          data-testid="pill-stopped"
          @click="selectStatusPill('stopped')"
        >
          <span class="cp-status-dot cp-status-dot--neutral" aria-hidden="true" />
          <span>已停机</span>
          <span v-if="pillCounts.stopped !== null" class="cp-pill-num cp-num">{{ pillCounts.stopped }}</span>
        </button>

        <button
          type="button"
          class="cp-filter-pill"
          :class="{ 'is-active': filters.breaker_only }"
          :aria-pressed="filters.breaker_only"
          data-testid="pill-breaker"
          @click="selectStatusPill('breaker')"
        >
          <CpIcon name="lock" :size="16" style="color: #FF9900;" />
          <span>熔断</span>
          <span v-if="pillCounts.breaker !== null" class="cp-pill-num cp-num">{{ pillCounts.breaker }}</span>
        </button>
      </div>

      <div class="cp-segmented" role="group" aria-label="视图切换">
        <button
          type="button"
          class="cp-segmented-btn"
          :class="{ 'is-active': viewMode === 'cards' }"
          :aria-pressed="viewMode === 'cards'"
          aria-label="卡片视图"
          title="卡片视图"
          data-testid="view-mode-cards"
          @click="switchViewMode('cards')"
        >
          <CpIcon name="grid" :size="18" />
          <span class="cp-seg-text">卡片</span>
        </button>
        <button
          type="button"
          class="cp-segmented-btn"
          :class="{ 'is-active': viewMode === 'table' }"
          :aria-pressed="viewMode === 'table'"
          aria-label="表格视图"
          title="表格视图"
          data-testid="view-mode-table"
          @click="switchViewMode('table')"
        >
          <CpIcon name="list" :size="18" />
          <span class="cp-seg-text">表格</span>
        </button>
      </div>
    </div>

    <!-- Search & Filter Bar -->
    <section class="cp-inst-filter-row" aria-label="检索与筛选" data-testid="instances-filter-card">
      <form class="cp-inst-search-form" @submit.prevent="handleSearchSubmit">
        <div class="cp-inst-search-wrap">
          <CpIcon name="search" :size="18" class="cp-inst-search-icon" />
          <input
            v-model="searchInput"
            type="search"
            class="cp-input cp-inst-search-input"
            placeholder="搜索名称或 IP 地址"
            aria-label="搜索名称或 IP 地址"
            data-testid="filter-search"
          />
          <button
            v-if="searchInput"
            type="button"
            class="cp-inst-search-clear"
            aria-label="清空搜索"
            @click="clearSearch"
          >
            <CpIcon name="close" :size="14" />
          </button>
        </div>
      </form>

      <select
        v-model="filters.account_id"
        class="cp-select cp-inst-filter-select"
        aria-label="按云账号筛选"
        data-testid="filter-account"
        @change="applyFilters()"
      >
        <option value="">全部账号</option>
        <option v-for="acc in accounts" :key="acc.id" :value="acc.id">
          {{ acc.alias }}
        </option>
      </select>

      <select
        v-model="filters.region"
        class="cp-select cp-inst-filter-select"
        aria-label="按区域筛选"
        data-testid="filter-region"
        @change="applyFilters()"
      >
        <option value="">全部区域</option>
        <option v-for="reg in regionOptions" :key="reg" :value="reg">
          {{ getInstanceRegionLabel(reg) }} ({{ reg }})
        </option>
      </select>

      <div ref="moreFiltersWrapRef" class="cp-more-filters-wrap">
        <button
          type="button"
          class="cp-btn cp-inst-more-btn"
          :aria-expanded="moreFiltersOpen"
          data-testid="more-filters-btn"
          @click.stop="moreFiltersOpen = !moreFiltersOpen"
        >
          <CpIcon name="filter" :size="16" />
          <span>更多筛选</span>
        </button>

        <form
          v-show="moreFiltersOpen"
          class="cp-more-filters-panel"
          @submit.prevent="applyFilters"
        >
          <div class="cp-more-filters-head">
            <strong>高级筛选与本页过滤</strong>
            <button
              type="button"
              class="cp-btn cp-btn-sm cp-btn-ghost"
              aria-label="关闭筛选面板"
              @click="moreFiltersOpen = false"
            >
              <CpIcon name="close" :size="14" />
            </button>
          </div>

          <div class="cp-field-group">
            <label for="filter-state">运行状态（服务端筛选）</label>
            <select id="filter-state" v-model="filters.state" class="cp-select" data-testid="filter-state">
              <option value="">全部状态</option>
              <option value="running">运行中 (running)</option>
              <option value="stopped">已停机 (stopped)</option>
              <option value="pending">启动中 (pending)</option>
              <option value="stopping">停止中 (stopping)</option>
              <option value="rebooting">重启中 (rebooting)</option>
              <option value="unmonitored">已移除监控 (unmonitored)</option>
              <option value="unknown">未知 (unknown)</option>
            </select>
          </div>

          <div class="cp-grid-2">
            <div class="cp-field-group">
              <label for="filter-ip">精确 IP 地址（服务端）</label>
              <input
                id="filter-ip"
                v-model="filters.ip"
                type="text"
                class="cp-input"
                placeholder="例如 203.0.113.10"
                data-testid="filter-ip"
              />
            </div>

            <div class="cp-field-group">
              <label for="filter-q">名称 / 云端标识（服务端）</label>
              <input
                id="filter-q"
                v-model="filters.q"
                type="text"
                class="cp-input"
                placeholder="别名或 cloud_name"
                data-testid="filter-q"
              />
            </div>
          </div>

          <div v-if="isSuperAdmin" class="cp-field-group">
            <label for="filter-owner">归属用户（服务端筛选）</label>
            <select id="filter-owner" v-model="filters.owner_user_id" class="cp-select" data-testid="filter-owner">
              <option value="">全部用户</option>
              <option v-for="u in users" :key="u.id" :value="u.id">
                {{ u.display_name || u.username }} ({{ u.role }})
              </option>
            </select>
          </div>

          <div class="cp-local-filter-box">
            <div class="cp-local-filter-title">本页筛选（仅对当前响应页生效）</div>
            <div class="cp-field-group">
              <label for="filter-tag">标签筛选（本页筛选，key=value）</label>
              <input
                id="filter-tag"
                v-model="filters.tag"
                type="text"
                class="cp-input"
                placeholder="例如 env=prod"
                data-testid="filter-tag"
              />
            </div>
            <label class="cp-check-label">
              <input v-model="filters.breaker_only" type="checkbox" data-testid="filter-breaker-only" />
              <span>仅显示熔断锁实例（本页筛选）</span>
            </label>
          </div>

          <div class="cp-row-actions" style="justify-content: flex-end;">
            <button type="button" class="cp-btn cp-btn-sm" data-testid="reset-filters-btn" @click="resetFilters">
              重置
            </button>
            <button type="submit" class="cp-btn cp-btn-sm cp-btn-primary" data-testid="apply-filters-btn">
              应用筛选
            </button>
          </div>
        </form>
      </div>

      <div class="cp-inst-sort-wrap">
        <select
          v-model="filters.sort_by"
          class="cp-select cp-inst-sort-select"
          aria-label="排序字段"
          data-testid="filter-sort-by"
          @change="applyFilters()"
        >
          <option value="created_at">创建时间</option>
          <option value="alias">实例名称</option>
          <option value="state">运行状态</option>
          <option value="region">区域</option>
          <option value="traffic_used_bytes">已用流量</option>
          <option value="expires_at">到期时间</option>
        </select>
        <button
          type="button"
          class="cp-btn cp-inst-sort-dir-btn"
          :aria-label="filters.sort_dir === 'desc' ? '当前降序，点击切换升序' : '当前升序，点击切换降序'"
          :title="filters.sort_dir === 'desc' ? '降序' : '升序'"
          data-testid="filter-sort-dir"
          @click="toggleSortDir"
        >
          {{ filters.sort_dir === 'desc' ? '↓' : '↑' }}
        </button>
      </div>
    </section>

    <!-- Active filter chips -->
    <div v-if="hasActiveAnyFilter" class="cp-active-filters-bar">
      <span v-if="hasLocalPageFilter" class="cp-badge cp-badge-warning">
        本页筛选生效中
      </span>
      <span v-if="filters.state" class="cp-badge">状态：{{ filters.state }}</span>
      <span v-if="filters.account_id" class="cp-badge">账号：{{ filters.account_id }}</span>
      <span v-if="filters.region" class="cp-badge">区域：{{ filters.region }}</span>
      <span v-if="filters.ip" class="cp-badge">IP：{{ filters.ip }}</span>
      <span v-if="filters.q" class="cp-badge">关键词：{{ filters.q }}</span>
      <span v-if="filters.tag" class="cp-badge">标签(本页)：{{ filters.tag }}</span>
      <span v-if="filters.breaker_only" class="cp-badge cp-badge-warning">熔断锁(本页)</span>
      <button type="button" class="cp-btn cp-btn-sm cp-btn-ghost" @click="resetFilters">
        清除全部筛选
      </button>
    </div>

    <!-- Selection & Batch Row -->
    <section class="cp-inst-selection-row" aria-label="批量选择与操作" data-testid="batch-actions-bar">
      <label class="cp-select-all-label">
        <input
          type="checkbox"
          class="cp-checkbox"
          :checked="allVisibleSelected"
          :indeterminate="someVisibleSelected"
          :disabled="isReadonly || filteredInstances.length === 0"
          data-testid="select-all-visible"
          @change="toggleSelectAll(($event.target as HTMLInputElement).checked)"
        />
        <span>全选本页</span>
      </label>

      <span class="cp-sel-divider" aria-hidden="true" />

      <div ref="batchMenuWrapRef" class="cp-batch-menu-wrap">
        <DisabledActionHint
          id="batch-actions-readonly-hint"
          :disabled="isReadonly"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, disabled }">
            <div class="cp-batch-trigger-row" :aria-describedby="describedBy">
              <button
                type="button"
                class="cp-batch-trigger-btn"
                :disabled="disabled || selectedIds.length === 0"
                :aria-expanded="batchMenuOpen"
                data-testid="batch-menu-trigger"
                @click.stop="batchMenuOpen = !batchMenuOpen"
              >
                <span>批量操作</span>
                <span v-if="selectedIds.length > 0" class="cp-batch-count-badge cp-num">
                  {{ selectedIds.length }}
                </span>
                <CpIcon name="chevron-down" :size="15" />
              </button>

              <button
                v-if="selectedIds.length > 0 && !disabled"
                type="button"
                class="cp-btn cp-btn-sm cp-btn-ghost"
                data-testid="clear-selection-btn"
                @click="selectedIds = []"
              >
                清空已选
              </button>

              <span
                v-if="selectionNotice"
                class="cp-field-help"
                role="status"
                aria-live="polite"
                data-testid="selection-notice"
              >
                {{ selectionNotice }}
              </span>
            </div>

            <div
              v-show="batchMenuOpen"
              class="cp-batch-popover"
              role="dialog"
              aria-label="批量操作配置与触发"
            >
              <div class="cp-field-group">
                <label for="batch-action-select">批量运维动作（已选 {{ selectedIds.length }} 台）</label>
                <select
                  id="batch-action-select"
                  v-model="batchAction"
                  class="cp-select"
                  :disabled="disabled"
                  data-testid="batch-action-select"
                >
                  <option value="start">批量开机</option>
                  <option value="stop">批量关机</option>
                  <option value="reboot">批量重启 (RebootInstance)</option>
                  <option value="refresh">批量刷新状态</option>
                  <option value="rotate_ip">批量更换公网 IP</option>
                  <option value="snapshot">批量创建快照</option>
                  <option value="apply_policy">批量应用流量策略</option>
                </select>
              </div>

              <div v-if="batchAction === 'apply_policy'" class="cp-field-group">
                <label for="batch-policy-select">选择流量规则</label>
                <select
                  id="batch-policy-select"
                  v-model="batchPolicyId"
                  class="cp-select"
                  :disabled="disabled"
                >
                  <option value="">选择流量规则…</option>
                  <option v-for="rule in trafficRules" :key="rule.id" :value="rule.id">
                    {{ rule.scope_type }} / {{ rule.action_mode }} ({{ rule.id }})
                  </option>
                </select>
              </div>

              <label class="cp-check-label">
                <input v-model="batchSequential" type="checkbox" :disabled="disabled" />
                <span>串行执行（逐台顺序提交）</span>
              </label>

              <div class="cp-batch-pop-actions">
                <button
                  type="button"
                  class="cp-btn cp-btn-sm cp-btn-primary"
                  :disabled="disabled || selectedIds.length === 0 || batchBusy"
                  data-testid="batch-preview-btn"
                  @click="openBatchPreview()"
                >
                  预览并执行批量操作
                </button>
                <div class="cp-dropdown-divider" />
                <button
                  type="button"
                  class="cp-btn cp-btn-sm cp-btn-warning"
                  :disabled="disabled || selectedIds.length === 0 || batchBusy"
                  data-testid="batch-unmonitor-btn"
                  @click="openBatchPreview('remove_monitoring')"
                >
                  仅移除监控
                </button>
                <button
                  type="button"
                  class="cp-btn cp-btn-sm cp-btn-danger"
                  :disabled="disabled || selectedIds.length === 0 || batchBusy || !dangerAllowDestroy"
                  data-testid="batch-destroy-btn"
                  @click="openBatchPreview('destroy')"
                >
                  永久销毁 AWS 云端实例
                </button>
              </div>
            </div>
          </template>
        </DisabledActionHint>
      </div>
    </section>

    <!-- Active Batch Progress -->
    <section
      v-if="activeBatch"
      class="cp-card"
      aria-label="当前批量任务进度"
      data-testid="active-batch-panel"
    >
      <div class="cp-compute-header">
        <div>
          <strong>批次进度：{{ activeBatch.id }}</strong>
          <p class="cp-field-help cp-num">
            动作：{{ actionLabel(activeBatch.action) }} · 成功 {{ activeBatch.succeeded_count }} / 失败 {{ activeBatch.failed_count }} / 待处理 {{ activeBatch.pending_count }} / 已取消 {{ activeBatch.cancelled_count }}（共 {{ activeBatch.total_count }} 台）
          </p>
        </div>
        <div class="cp-row-actions">
          <button type="button" class="cp-btn cp-btn-sm" @click="fetchBatchDetail(activeBatch.id)">
            刷新进度
          </button>
          <button
            v-if="!isReadonly && activeBatch.pending_count > 0"
            type="button"
            class="cp-btn cp-btn-sm cp-btn-warning"
            data-testid="batch-cancel-pending-btn"
            @click="handleCancelBatchPending"
          >
            取消未开始项
          </button>
          <button
            v-if="!isReadonly && activeBatch.failed_count > 0"
            type="button"
            class="cp-btn cp-btn-sm cp-btn-primary"
            data-testid="batch-retry-failed-btn"
            @click="handleRetryBatchFailed"
          >
            仅重试失败项
          </button>
          <button
            type="button"
            class="cp-btn cp-btn-sm"
            data-testid="batch-export-json-btn"
            @click="handleExportBatch('json')"
          >
            导出 JSON
          </button>
          <button
            type="button"
            class="cp-btn cp-btn-sm"
            data-testid="batch-export-csv-btn"
            @click="handleExportBatch('csv')"
          >
            导出 CSV
          </button>
        </div>
      </div>

      <div class="cp-table-wrap" style="margin-top: 12px;">
        <table class="cp-table">
          <thead>
            <tr>
              <th>实例 ID</th>
              <th>任务 ID</th>
              <th>状态</th>
              <th>错误信息</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in activeBatch.items" :key="item.job_id">
              <td>
                <RouterLink :to="`/instances/${item.instance_id}`">{{ item.instance_id }}</RouterLink>
              </td>
              <td><code>{{ item.job_id }}</code></td>
              <td>
                <span :class="jobStatusMeta(item.status).badgeClass">
                  {{ jobStatusMeta(item.status).label }}
                </span>
              </td>
              <td>{{ item.error_message || '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Results Region (Card View default / Table View) -->
    <div ref="resultsContainerRef" :aria-busy="loading ? 'true' : 'false'">
      <!-- Loading Skeleton -->
      <div
        v-if="loading"
        class="cp-skeleton-grid"
        role="status"
        aria-label="正在加载服务器列表"
      >
        <div v-for="n in 6" :key="n" class="cp-skeleton-card">
          <div class="cp-skeleton-line" style="width: 55%; height: 22px;" />
          <div class="cp-skeleton-line" style="width: 75%;" />
          <div class="cp-skeleton-row" />
          <div class="cp-skeleton-line" style="width: 100%; height: 12px;" />
        </div>
      </div>

      <!-- Empty State -->
      <EmptyState
        v-else-if="filteredInstances.length === 0"
        icon="instances"
        :title="hasActiveAnyFilter ? '当前筛选条件下没有匹配的服务器' : '暂无纳管的服务器实例'"
        :description="
          hasActiveAnyFilter
            ? '可调整或清除筛选条件；若启用了本页标签或熔断筛选，也可翻页检查下一页数据。'
            : '您可以创建新服务器，或在云账号详情中同步并认领已有 Lightsail 实例。'
        "
        data-testid="instances-empty"
      >
        <template #actions>
          <button
            v-if="hasActiveAnyFilter"
            type="button"
            class="cp-btn cp-btn-primary"
            @click="resetFilters"
          >
            清除筛选
          </button>
          <button
            v-if="pagination.has_more"
            type="button"
            class="cp-btn"
            @click="goNextPage"
          >
            查看下一页 →
          </button>
          <RouterLink
            v-if="!hasActiveAnyFilter && canWrite"
            to="/instances/create"
            class="cp-btn cp-btn-primary"
          >
            ＋ 创建服务器
          </RouterLink>
        </template>
      </EmptyState>

      <!-- Card View (Default) -->
      <section
        v-else-if="viewMode === 'cards'"
        class="cp-inst-cards-grid"
        aria-label="服务器卡片列表"
        data-testid="instances-cards-grid"
      >
        <InstanceCard
          v-for="inst in filteredInstances"
          :key="inst.id"
          :instance="inst"
          :bundle="bundleById.get(inst.bundle_id) ?? null"
          :selected="selectedIds.includes(inst.id)"
          :can-manage="!isReadonly"
          @toggle-select="toggleSelectOne($event)"
          @open-menu="(id, anchor) => openInstanceMenu(id, anchor)"
          @action="handleCardActionEvent"
        />
      </section>

      <!-- Table View (Single Rounded White Card on Desktop, Compact Comparison Cards <768px) -->
      <section
        v-else
        class="cp-table-card"
        aria-label="服务器表格列表"
        data-testid="instances-table-card"
      >
        <div class="cp-table-wrap">
          <table class="cp-table cp-inst-table" data-testid="instances-table">
            <thead>
              <tr>
                <th style="width: 44px;">
                  <input
                    type="checkbox"
                    aria-label="全选当前页实例"
                    :checked="allVisibleSelected"
                    :indeterminate="someVisibleSelected"
                    :disabled="isReadonly"
                    @change="toggleSelectAll(($event.target as HTMLInputElement).checked)"
                  />
                </th>
                <th>系统与名称 / 归属</th>
                <th>账号与区域</th>
                <th>状态与锁</th>
                <th>地址</th>
                <th>规格</th>
                <th>本月流量</th>
                <th class="cp-table-col-actions">操作</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="inst in filteredInstances"
                :key="inst.id"
                :class="{ 'is-selected': selectedIds.includes(inst.id) }"
                :aria-selected="selectedIds.includes(inst.id)"
                :data-instance-id="inst.id"
                :data-testid="`instance-row-${inst.id}`"
              >
                <td>
                  <input
                    type="checkbox"
                    :aria-label="`选择实例 ${getInstanceDisplayName(inst)}`"
                    :checked="selectedIds.includes(inst.id)"
                    :disabled="isReadonly"
                    :data-testid="`select-instance-${inst.id}`"
                    @change="toggleSelectOne(inst.id, ($event.target as HTMLInputElement).checked)"
                  />
                </td>
                <td>
                  <div class="cp-table-identity">
                    <OsIcon :platform="inst.platform" :blueprint-id="inst.blueprint_id" :size="28" />
                    <div style="min-width: 0;">
                      <RouterLink :to="`/instances/${inst.id}`" class="cp-table-name">
                        {{ getInstanceDisplayName(inst) }}
                      </RouterLink>
                      <div class="cp-field-help">
                        <code>{{ inst.cloud_name }}</code> · {{ inst.owner_username || inst.owner_user_id }}
                      </div>
                    </div>
                  </div>
                </td>
                <td>
                  <div>{{ inst.account_alias }}</div>
                  <div class="cp-field-help">
                    {{ getInstanceRegionLabel(inst.region) }} · {{ inst.region }}
                  </div>
                </td>
                <td>
                  <div class="cp-chip-list">
                    <span
                      :class="getInstanceStateMeta(inst.state).tone === 'success' ? 'cp-badge cp-badge-success' : getInstanceStateMeta(inst.state).tone === 'warning' ? 'cp-badge cp-badge-warning' : getInstanceStateMeta(inst.state).tone === 'danger' ? 'cp-badge cp-badge-danger' : 'cp-badge'"
                      :data-testid="`state-badge-${inst.id}`"
                    >
                      {{ getInstanceStateMeta(inst.state).label }}
                    </span>
                    <span v-if="!inst.monitored" class="cp-badge cp-badge-warning">未纳管监控</span>
                    <span
                      v-for="lock in inst.active_lock_types"
                      :key="lock"
                      :class="lockTypeMeta(lock).badgeClass"
                      :data-testid="`lock-badge-${inst.id}-${lock}`"
                    >
                      {{ lockTypeMeta(lock).label }}
                    </span>
                    <span
                      v-if="activeCountdownByInstance.has(inst.id)"
                      class="cp-badge cp-badge-danger"
                      :data-testid="`countdown-badge-${inst.id}`"
                    >
                      待销毁
                    </span>
                  </div>
                </td>
                <td class="cp-num">
                  <div>{{ getInstanceAddressInfo(inst).label }}</div>
                  <div v-if="inst.private_ipv4 && inst.public_ipv4" class="cp-field-help">
                    私网 {{ inst.private_ipv4 }}
                  </div>
                </td>
                <td class="cp-num">
                  <div>
                    {{ resolveInstanceSpecs(inst, bundleById.get(inst.bundle_id)).cpuLabel }} /
                    {{ resolveInstanceSpecs(inst, bundleById.get(inst.bundle_id)).ramLabel }}
                  </div>
                  <div class="cp-field-help">
                    磁盘 {{ resolveInstanceSpecs(inst, bundleById.get(inst.bundle_id)).diskLabel }}
                  </div>
                </td>
                <td class="cp-num">
                  <div>
                    {{ getTrafficProgress(inst).usedLabel }} / {{ getTrafficProgress(inst).quotaLabel }}
                  </div>
                  <div
                    v-if="getTrafficProgress(inst).percent !== null"
                    class="cp-progress-track"
                    style="margin-top: 6px; height: 8px; max-width: 140px;"
                  >
                    <div
                      class="cp-progress-fill"
                      :class="
                        getTrafficProgress(inst).barTone === 'warning'
                          ? 'warn'
                          : getTrafficProgress(inst).barTone === 'purple'
                            ? 'is-muted'
                            : ''
                      "
                      :style="{ width: `${getTrafficProgress(inst).percent}%` }"
                    />
                  </div>
                </td>
                <td class="cp-table-col-actions">
                  <div class="cp-row-actions">
                    <RouterLink :to="`/instances/${inst.id}`" class="cp-btn cp-btn-sm cp-btn-ghost">
                      详情
                    </RouterLink>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :disabled="isReadonly"
                      :data-testid="`table-manage-${inst.id}`"
                      @click.stop="openInstanceMenu(inst.id, $event.currentTarget as HTMLElement)"
                    >
                      管理 ▾
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- Mobile Table Mode (<768px): Compact Comparison Cards -->
        <div class="cp-mobile-cards cp-inst-compact-list" data-testid="instances-mobile-cards">
          <article
            v-for="inst in filteredInstances"
            :key="inst.id"
            class="cp-mobile-card cp-inst-compact-row"
            :class="{ 'is-selected': selectedIds.includes(inst.id) }"
            :data-instance-id="inst.id"
            :data-testid="`instance-card-${inst.id}`"
          >
            <div class="cp-inst-compact-main">
              <label class="cp-check-label">
                <input
                  type="checkbox"
                  :checked="selectedIds.includes(inst.id)"
                  :disabled="isReadonly"
                  @change="toggleSelectOne(inst.id, ($event.target as HTMLInputElement).checked)"
                />
                <OsIcon :platform="inst.platform" :blueprint-id="inst.blueprint_id" :size="24" />
                <RouterLink :to="`/instances/${inst.id}`" style="font-weight: 700; text-decoration: none;">
                  {{ getInstanceDisplayName(inst) }}
                </RouterLink>
              </label>

              <span class="cp-badge">
                {{ getInstanceStateMeta(inst.state).label }}
              </span>
            </div>

            <div class="cp-mobile-card-row cp-num">
              <span class="cp-text-muted">本月流量</span>
              <strong>{{ getTrafficProgress(inst).usedLabel }} / {{ getTrafficProgress(inst).quotaLabel }}</strong>
            </div>

            <div class="cp-row-actions" style="justify-content: space-between;">
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-ghost"
                @click="toggleMobileExpandRow(inst.id)"
              >
                {{ expandedMobileRowIds.includes(inst.id) ? '收起字段' : '展开详情' }}
              </button>
              <div class="cp-row-actions">
                <RouterLink :to="`/instances/${inst.id}`" class="cp-btn cp-btn-sm">
                  详情
                </RouterLink>
                <button
                  type="button"
                  class="cp-btn cp-btn-sm"
                  :disabled="isReadonly"
                  @click.stop="openInstanceMenu(inst.id, $event.currentTarget as HTMLElement)"
                >
                  管理 ▾
                </button>
              </div>
            </div>

            <div v-if="expandedMobileRowIds.includes(inst.id)" class="cp-inst-compact-extra">
              <div><strong>账号：</strong>{{ inst.account_alias }} · {{ getInstanceRegionLabel(inst.region) }}</div>
              <div class="cp-num"><strong>地址：</strong>{{ getInstanceAddressInfo(inst).label }}</div>
              <div class="cp-num">
                <strong>规格：</strong>
                {{ resolveInstanceSpecs(inst, bundleById.get(inst.bundle_id)).cpuLabel }} /
                {{ resolveInstanceSpecs(inst, bundleById.get(inst.bundle_id)).ramLabel }} /
                {{ resolveInstanceSpecs(inst, bundleById.get(inst.bundle_id)).diskLabel }}
              </div>
              <div v-if="getPrimaryLockBadge(inst.active_lock_types)">
                <strong>锁：</strong>{{ getPrimaryLockBadge(inst.active_lock_types)?.label }}
              </div>
            </div>
          </article>
        </div>
      </section>

      <!-- Pagination Footer (kept reachable even when local filter yields 0 matches and has_more is true) -->
      <footer
        v-if="!loading && (filteredInstances.length > 0 || pagination.has_more || cursorHistory.length > 0)"
        class="cp-pagination"
        data-testid="instances-pagination"
      >
        <span class="cp-field-help cp-num">{{ paginationScopeText }}</span>

        <div class="cp-pagination-pages">
          <button
            type="button"
            class="cp-pagination-btn"
            :disabled="cursorHistory.length === 0"
            aria-label="上一页"
            data-testid="prev-page-btn"
            @click="goPrevPage"
          >
            <CpIcon name="chevron-left" :size="16" />
          </button>

          <span class="cp-pagination-btn is-active" aria-current="page">
            {{ currentPageNumber }}
          </span>

          <button
            type="button"
            class="cp-pagination-btn"
            :disabled="!pagination.has_more"
            aria-label="下一页"
            data-testid="next-page-btn"
            @click="goNextPage"
          >
            <CpIcon name="chevron-right" :size="16" />
          </button>
        </div>
      </footer>
    </div>

    <!-- Shared Floating Instance Management Menu (used by both Card & Table) -->
    <div
      v-if="activeMenuInstance"
      ref="cardMenuRef"
      class="cp-dropdown-menu cp-inst-floating-menu"
      :style="menuStyle"
      role="menu"
      :aria-label="`${getInstanceDisplayName(activeMenuInstance)} 管理菜单`"
      data-testid="instance-action-menu"
      @click.stop
    >
      <div class="cp-inst-menu-meta">
        <strong>{{ getInstanceDisplayName(activeMenuInstance) }}</strong>
        <span>{{ activeMenuInstance.account_alias }} · {{ activeMenuInstance.owner_username || activeMenuInstance.owner_user_id }}</span>
        <span class="cp-mono">{{ activeMenuInstance.cloud_name }}</span>
      </div>
      <div class="cp-dropdown-divider" />

      <button
        type="button"
        class="cp-dropdown-item"
        role="menuitem"
        :disabled="isStartDisabled(activeMenuInstance) || activeMenuInstance.state === 'running'"
        :data-testid="`action-start-${activeMenuInstance.id}`"
        @click="runSingleAction(activeMenuInstance, 'start')"
      >
        <CpIcon name="play" :size="15" />
        <span>开机</span>
      </button>

      <button
        type="button"
        class="cp-dropdown-item"
        role="menuitem"
        :disabled="isReadonly || activeMenuInstance.state === 'stopped'"
        :data-testid="`action-stop-${activeMenuInstance.id}`"
        @click="runSingleAction(activeMenuInstance, 'stop')"
      >
        <CpIcon name="pause" :size="15" />
        <span>关机</span>
      </button>

      <button
        type="button"
        class="cp-dropdown-item"
        role="menuitem"
        :disabled="isReadonly"
        :data-testid="`action-reboot-${activeMenuInstance.id}`"
        @click="runSingleAction(activeMenuInstance, 'reboot')"
      >
        <CpIcon name="restart" :size="15" />
        <span>重启</span>
      </button>

      <button
        type="button"
        class="cp-dropdown-item"
        role="menuitem"
        :disabled="isReadonly"
        @click="runSingleAction(activeMenuInstance, 'refresh')"
      >
        <CpIcon name="refresh" :size="15" />
        <span>刷新云端状态</span>
      </button>

      <div class="cp-dropdown-divider" />

      <button
        type="button"
        class="cp-dropdown-item"
        role="menuitem"
        :disabled="isRotateIpDisabled(activeMenuInstance)"
        :title="isRotateIpDisabled(activeMenuInstance) ? '静态 IP 或仅 IPv6 不支持动态换 IP' : undefined"
        :data-testid="`action-rotate-ip-${activeMenuInstance.id}`"
        @click="runSingleAction(activeMenuInstance, 'rotate_ip')"
      >
        <CpIcon name="globe" :size="15" />
        <span>更换公网 IP</span>
      </button>

      <button
        type="button"
        class="cp-dropdown-item"
        role="menuitem"
        :disabled="isReadonly"
        @click="runSingleAction(activeMenuInstance, 'snapshot')"
      >
        <CpIcon name="snapshot" :size="15" />
        <span>创建快照</span>
      </button>

      <button
        type="button"
        class="cp-dropdown-item"
        role="menuitem"
        :disabled="isReadonly"
        @click="runSingleAction(activeMenuInstance, 'apply_policy')"
      >
        <CpIcon name="traffic" :size="15" />
        <span>应用流量策略</span>
      </button>

      <button
        v-if="!activeMenuInstance.monitored"
        type="button"
        class="cp-dropdown-item"
        role="menuitem"
        :disabled="isReadonly"
        @click="runSingleAction(activeMenuInstance, 're_monitor')"
      >
        <CpIcon name="eye" :size="15" />
        <span>重新纳管监控</span>
      </button>

      <button
        v-if="
          activeCountdownByInstance.has(activeMenuInstance.id) ||
          activeMenuInstance.active_lock_types.includes('deletion_countdown')
        "
        type="button"
        class="cp-dropdown-item cp-dropdown-item--warning"
        role="menuitem"
        :data-testid="`action-countdown-${activeMenuInstance.id}`"
        @click="
          closeInstanceMenu();
          router.push({ path: '/traffic/countdowns', query: { instance_id: activeMenuInstance.id } })
        "
      >
        <CpIcon name="clock" :size="15" />
        <span>处理待销毁倒计时</span>
      </button>

      <div class="cp-dropdown-divider" />

      <button
        type="button"
        class="cp-dropdown-item cp-dropdown-item--warning"
        role="menuitem"
        :disabled="isReadonly || !activeMenuInstance.monitored"
        :data-testid="`action-unmonitor-${activeMenuInstance.id}`"
        @click="runSingleAction(activeMenuInstance, 'remove_monitoring')"
      >
        <CpIcon name="warning" :size="15" />
        <span>仅移除监控</span>
      </button>

      <button
        type="button"
        class="cp-dropdown-item cp-dropdown-item--danger"
        role="menuitem"
        :disabled="isReadonly || activeMenuInstance.protection_locked || !dangerAllowDestroy"
        :title="activeMenuInstance.protection_locked ? '已开启销毁保护锁，请先前往详情解除' : undefined"
        :data-testid="`action-destroy-${activeMenuInstance.id}`"
        @click="runSingleAction(activeMenuInstance, 'destroy')"
      >
        <CpIcon name="trash" :size="15" />
        <span>永久销毁 AWS 实例</span>
      </button>
    </div>

    <!-- Single Snapshot Modal -->
    <ComputeModal :open="singleSnapOpen" title="创建实例快照" @close="singleSnapOpen = false">
      <form class="cp-form-stack" @submit.prevent="submitSingleSnapshot">
        <div class="cp-field-group">
          <label for="single-snap-name">快照名称</label>
          <input id="single-snap-name" v-model="singleSnapName" type="text" class="cp-input" required />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="singleSnapOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="singleSnapBusy">
            {{ singleSnapBusy ? '提交中…' : '创建快照' }}
          </button>
        </div>
      </form>
    </ComputeModal>

    <!-- Single Apply Policy Modal -->
    <ComputeModal :open="singlePolicyOpen" title="应用流量策略" @close="singlePolicyOpen = false">
      <form class="cp-form-stack" @submit.prevent="submitSinglePolicy">
        <div class="cp-field-group">
          <label for="single-policy-select">选择流量规则</label>
          <select id="single-policy-select" v-model="singlePolicyId" class="cp-select" required>
            <option value="" disabled>请选择…</option>
            <option v-for="r in trafficRules" :key="r.id" :value="r.id">
              {{ r.scope_type }} · {{ r.action_mode }} ({{ r.id }})
            </option>
          </select>
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="singlePolicyOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="!singlePolicyId">
            确认应用
          </button>
        </div>
      </form>
    </ComputeModal>

    <!-- Batch Preview Modal -->
    <ComputeModal
      :open="batchPreviewOpen"
      :title="`批量操作预览：${actionLabel(batchAction)}`"
      wide
      @close="batchPreviewOpen = false"
    >
      <div v-if="batchPreview" class="cp-form-stack" data-testid="batch-preview-modal">
        <div
          class="cp-notice-box"
          :class="
            batchPreview.action === 'destroy'
              ? 'cp-notice-danger'
              : batchPreview.action === 'remove_monitoring'
                ? 'cp-notice-warning'
                : 'cp-notice-primary'
          "
        >
          目标总数：<strong>{{ batchPreview.total_count }}</strong> 台 · 可执行：<strong>{{ batchPreview.eligible_count }}</strong> 台
          <template v-if="batchPreview.action === 'remove_monitoring'">
            · <strong>仅移除面板监控，不会关机或销毁 AWS 云端实例！</strong>
          </template>
          <template v-else-if="batchPreview.action === 'destroy'">
            · <strong>将永久销毁可执行列表中的 AWS 云端实例，操作不可逆！</strong>
          </template>
        </div>

        <div class="cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr>
                <th>实例</th>
                <th>可执行性</th>
                <th>原因说明</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="t in batchPreview.targets" :key="t.instance_id">
                <td>{{ t.alias }} (<code>{{ t.instance_id }}</code>)</td>
                <td>
                  <span :class="t.eligible ? 'cp-badge cp-badge-success' : 'cp-badge cp-badge-danger'">
                    {{ t.eligible ? '可执行' : '已拦截' }}
                  </span>
                </td>
                <td>{{ t.ineligible_reason || '—' }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="batchPreviewOpen = false">
            取消
          </button>
          <button
            type="button"
            class="cp-btn"
            :class="
              batchPreview.action === 'destroy'
                ? 'cp-btn-danger'
                : batchPreview.action === 'remove_monitoring'
                  ? 'cp-btn-warning'
                  : 'cp-btn-primary'
            "
            :disabled="batchPreview.eligible_count === 0 || batchBusy || batchPreviewStale"
            data-testid="confirm-batch-preview-btn"
            @click="proceedFromBatchPreview"
          >
            {{
              batchPreview.action === 'destroy'
                ? '下一步：进入销毁高危确认'
                : batchPreview.action === 'remove_monitoring'
                  ? '下一步：确认移除监控'
                  : '确认提交批量执行'
            }}
          </button>
        </div>
      </div>
      <div v-else-if="batchPreviewStale" class="cp-form-stack" data-testid="batch-preview-stale-notice">
        <div class="cp-notice-box cp-notice-warning" role="status" aria-live="polite">
          {{
            selectedInstances.length > 0
              ? '选中实例或批量参数已变更，当前预览结果已失效。请重新预览后再提交执行。'
              : '选中实例已清空或不再可见，当前预览已失效。请关闭弹窗并重新选择目标实例。'
          }}
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="batchPreviewOpen = false">
            关闭
          </button>
          <button
            type="button"
            class="cp-btn cp-btn-primary"
            :disabled="isReadonly || selectedInstances.length === 0 || batchBusy"
            data-testid="batch-repreview-btn"
            @click="openBatchPreview()"
          >
            重新预览
          </button>
        </div>
      </div>
    </ComputeModal>

    <!-- Single or Batch ConfirmDangerModal (unmonitor vs destroy) -->
    <ConfirmDangerModal
      :open="dangerOpen"
      :mode="dangerMode"
      :title="
        dangerMode === 'remove_monitoring'
          ? '仅移除监控（保留 AWS 云端实例）'
          : '永久销毁 AWS 云端实例（不可逆操作）'
      "
      :resource-name="
        dangerScope === 'single' && dangerTargetInstance
          ? dangerTargetInstance.alias
          : `共 ${selectedInstances.length} 台选中实例`
      "
      :resource-arn="
        dangerScope === 'single' && dangerTargetInstance
          ? dangerTargetInstance.cloud_arn
          : ''
      "
      :generation="
        dangerScope === 'single' && dangerTargetInstance
          ? dangerTargetInstance.generation
          : undefined
      "
      :protection-locked="
        dangerMode === 'destroy' &&
        (dangerScope === 'single'
          ? Boolean(dangerTargetInstance?.protection_locked)
          : batchDestroyAnyLocked)
      "
      :allow-destroy="dangerAllowDestroy"
      :billing-notice="
        dangerMode === 'destroy'
          ? '销毁后云端实例停止新增实例费用，但未勾选清理的静态 IPv4、附加磁盘或前置快照仍将持续产生 AWS 计费。'
          : undefined
      "
      :expected-confirm-text="
        dangerScope === 'single' && dangerTargetInstance
          ? dangerTargetInstance.alias
          : `DESTROY ${selectedInstances.length}`
      "
      :loading="dangerBusy"
      @close="dangerOpen = false"
      @request-reauth="auth.openReauthModal('完成安全重认证以确认实例高危操作')"
      @confirm="handleConfirmDanger"
    />
  </div>
</template>

<style scoped>
.cp-quota-pop-wrap {
  position: relative;
  display: inline-flex;
  align-items: center;
}

.cp-quota-chip-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-height: 28px;
  padding: 2px 10px;
  border-radius: 10px;
  border: 1px solid var(--cp-border-decor, #d5dfe9);
  background: var(--cp-surface, #ffffff);
  color: var(--cp-text-secondary, #303b50);
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}

.cp-quota-chip-btn:hover {
  border-color: var(--cp-primary, #005747);
  color: var(--cp-primary, #005747);
}

.cp-quota-popover {
  position: absolute;
  top: calc(100% + 8px);
  left: 0;
  z-index: 420;
  width: min(440px, 90vw);
  padding: 16px;
  border-radius: 14px;
  background: var(--cp-surface, #ffffff);
  border: 1px solid var(--cp-border, #e3eaf0);
  box-shadow: var(--cp-shadow-menu, 0 8px 24px rgba(15, 36, 56, 0.12));
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.cp-quota-pop-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.cp-quota-link {
  font-size: 13px;
  font-weight: 600;
  color: var(--cp-primary, #005747);
  text-decoration: none;
}

.cp-quota-grid {
  margin: 0;
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 14px;
}

.cp-quota-grid dt {
  font-size: 12px;
  color: var(--cp-text-muted, #526176);
}

.cp-quota-grid dd {
  margin: 2px 0 0;
  font-size: 13px;
  font-weight: 600;
  color: var(--cp-text, #080b0d);
}

.cp-inst-refresh-btn.is-spinning svg {
  animation: cp-spin 0.9s linear infinite;
}

@keyframes cp-spin {
  to {
    transform: rotate(360deg);
  }
}

@media (prefers-reduced-motion: reduce) {
  .cp-inst-refresh-btn.is-spinning svg {
    animation: none;
  }
}

.cp-inst-status-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
}

.cp-pill-num {
  font-size: 14px;
  color: var(--cp-text-muted, #526176);
}

.cp-filter-pill.is-active .cp-pill-num {
  color: var(--cp-primary-text, #004c3e);
}

.cp-inst-filter-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 14px;
}

.cp-inst-search-form {
  flex: 1 1 320px;
  max-width: 440px;
  min-width: 240px;
}

.cp-inst-search-wrap {
  position: relative;
  display: flex;
  align-items: center;
}

.cp-inst-search-icon {
  position: absolute;
  left: 14px;
  color: var(--cp-text-muted, #526176);
  pointer-events: none;
}

.cp-inst-search-input {
  padding-left: 40px;
  padding-right: 36px;
  background: var(--cp-surface, #ffffff);
  border-color: var(--cp-border, #e3eaf0);
  box-shadow: var(--cp-shadow-card);
}

.cp-inst-search-clear {
  position: absolute;
  right: 10px;
  border: 0;
  background: transparent;
  color: var(--cp-text-muted, #526176);
  cursor: pointer;
  padding: 4px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.cp-inst-filter-select {
  flex: 0 1 180px;
  min-width: 140px;
  background: var(--cp-surface, #ffffff);
  border-color: var(--cp-border, #e3eaf0);
  box-shadow: var(--cp-shadow-card);
}

.cp-more-filters-wrap {
  position: relative;
}

.cp-inst-more-btn {
  background: var(--cp-surface, #ffffff);
  border-color: var(--cp-border, #e3eaf0);
  box-shadow: var(--cp-shadow-card);
}

.cp-more-filters-panel {
  position: absolute;
  top: calc(100% + 8px);
  right: 0;
  z-index: 410;
  width: min(460px, 92vw);
  padding: 18px;
  border-radius: 16px;
  background: var(--cp-surface, #ffffff);
  border: 1px solid var(--cp-border, #e3eaf0);
  box-shadow: var(--cp-shadow-menu);
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.cp-more-filters-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.cp-local-filter-box {
  padding: 12px;
  border-radius: 12px;
  background: var(--cp-surface-muted, #f4f6f9);
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.cp-local-filter-title {
  font-size: 12px;
  font-weight: 700;
  color: var(--cp-warning, #8b4b00);
}

.cp-inst-sort-wrap {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin-left: auto;
}

.cp-inst-sort-select {
  width: auto;
  min-width: 148px;
  background: var(--cp-surface, #ffffff);
  border-color: var(--cp-border, #e3eaf0);
  box-shadow: var(--cp-shadow-card);
}

.cp-inst-sort-dir-btn {
  min-width: 44px;
  padding: 0 12px;
  background: var(--cp-surface, #ffffff);
  border-color: var(--cp-border, #e3eaf0);
  box-shadow: var(--cp-shadow-card);
}

.cp-active-filters-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.cp-inst-selection-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 14px;
}

.cp-select-all-label {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  font-size: 15px;
  font-weight: 500;
  color: var(--cp-text, #080b0d);
  cursor: pointer;
}

.cp-checkbox {
  width: 20px;
  height: 20px;
  margin: 0;
  cursor: pointer;
}

.cp-sel-divider {
  width: 1px;
  height: 18px;
  background: var(--cp-border-decor, #d5dfe9);
}

.cp-batch-menu-wrap {
  position: relative;
}

.cp-batch-trigger-row {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}

.cp-batch-trigger-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-height: 36px;
  padding: 4px 10px;
  border: 0;
  border-radius: 10px;
  background: transparent;
  color: var(--cp-text, #080b0d);
  font-size: 15px;
  font-weight: 600;
  cursor: pointer;
}

.cp-batch-trigger-btn:hover:not(:disabled) {
  background: rgba(255, 255, 255, 0.72);
}

.cp-batch-trigger-btn:disabled {
  color: var(--cp-text-muted, #526176);
  opacity: 0.65;
  cursor: not-allowed;
}

.cp-batch-count-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 22px;
  height: 22px;
  padding: 0 6px;
  border-radius: 999px;
  background: var(--cp-primary, #005747);
  color: #ffffff;
  font-size: 12px;
  font-weight: 700;
}

.cp-batch-popover {
  position: absolute;
  top: calc(100% + 8px);
  left: 0;
  z-index: 420;
  width: min(360px, 90vw);
  padding: 16px;
  border-radius: 16px;
  background: var(--cp-surface, #ffffff);
  border: 1px solid var(--cp-border, #e3eaf0);
  box-shadow: var(--cp-shadow-menu);
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.cp-batch-pop-actions {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.cp-inst-cards-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 18px 16px;
}

.cp-table-identity {
  display: flex;
  align-items: center;
  gap: 10px;
}

.cp-table-name {
  font-weight: 700;
  color: var(--cp-text, #080b0d);
  text-decoration: none;
}

.cp-table-name:hover {
  color: var(--cp-primary, #005747);
}

.cp-table-col-actions {
  position: sticky;
  right: 0;
  background: inherit;
}

.cp-inst-floating-menu {
  max-height: 80dvh;
  overflow-y: auto;
}

.cp-inst-menu-meta {
  padding: 6px 10px;
  display: flex;
  flex-direction: column;
  gap: 2px;
  font-size: 12px;
  color: var(--cp-text-muted, #526176);
}

.cp-inst-menu-meta strong {
  font-size: 13px;
  color: var(--cp-text, #080b0d);
}

.cp-dropdown-item--warning {
  color: var(--cp-warning, #8b4b00);
}

.cp-dropdown-item--warning:hover:not(:disabled) {
  background: var(--cp-warning-bg, #fff5de);
}

.cp-inst-compact-main {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.cp-inst-compact-extra {
  padding-top: 8px;
  border-top: 1px dashed var(--cp-border, #e3eaf0);
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 13px;
  color: var(--cp-text-secondary, #303b50);
}

@media (max-width: 1279px) {
  .cp-inst-cards-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 1023px) {
  .cp-inst-sort-wrap {
    margin-left: 0;
  }

  .cp-quota-chip-btn,
  .cp-batch-trigger-btn,
  .cp-inst-search-clear {
    min-height: 40px;
    min-width: 40px;
  }
}

@media (max-width: 767px) {
  .cp-quota-chip-btn,
  .cp-batch-trigger-btn,
  .cp-inst-search-clear {
    min-height: 44px;
    min-width: 44px;
  }

  .cp-inst-cards-grid {
    grid-template-columns: minmax(0, 1fr);
    gap: 12px;
  }

  .cp-inst-create-btn {
    min-height: 44px;
    padding: 0 14px;
  }

  .cp-inst-create-label {
    display: none;
  }

  .cp-seg-text {
    display: none;
  }

  .cp-filter-pills {
    flex-wrap: nowrap;
    overflow-x: auto;
    max-width: 100%;
    padding-bottom: 4px;
  }

  .cp-inst-search-form {
    flex: 1 1 100%;
    max-width: 100%;
  }

  .cp-inst-filter-select,
  .cp-inst-sort-select {
    flex: 1 1 140px;
  }
}
</style>
