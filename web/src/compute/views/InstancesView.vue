<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { ApiError, generateIdempotencyKey, type ApiSchemas } from '@/api/client'
import { markDataFresh, subscribeSseEvents, useAuthStore, announceStatus } from '@/shell/authStore'
import ConfirmDangerModal, { type ConfirmDangerPayload } from '@/shell/ConfirmDangerModal.vue'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import ComputeModal from '../components/ComputeModal.vue'
import { acquireComputeConfirmationToken, computeApi } from '../api'
import {
  downloadTextFile,
  formatBytes,
  formatMoney,
  formatTagsInput,
  formatUtcDateTime,
  instanceStateMeta,
  jobStatusMeta,
  lockTypeMeta,
} from '../helpers'
import '../compute.css'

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

const filters = reactive({
  account_id: '',
  region: '',
  state: '',
  ip: '',
  q: '',
  owner_user_id: '',
  tag: '',
  breaker_only: false,
  sort_by: 'created_at' as 'created_at' | 'alias' | 'state' | 'region' | 'traffic_used_bytes' | 'expires_at',
  sort_dir: 'desc' as 'asc' | 'desc',
  limit: 50,
})

const selectedIds = ref<string[]>([])
const batchAction = ref<ApiSchemas['InstanceActionType']>('start')
const batchSequential = ref(false)
const batchPolicyId = ref('')
const batchPreviewOpen = ref(false)
const batchPreview = ref<ApiSchemas['BatchPreviewResponse'] | null>(null)
const batchBusy = ref(false)
const activeBatch = ref<ApiSchemas['BatchDetail'] | null>(null)

// Single-instance or batch danger modal
const dangerOpen = ref(false)
const dangerMode = ref<'remove_monitoring' | 'destroy'>('remove_monitoring')
const dangerScope = ref<'single' | 'batch'>('single')
const dangerTargetInstance = ref<ApiSchemas['InstanceSummary'] | null>(null)
const dangerBusy = ref(false)

let unsubSse: (() => void) | null = null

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

const allVisibleSelected = computed(
  () =>
    filteredInstances.value.length > 0 &&
    filteredInstances.value.every((i) => selectedIds.value.includes(i.id)),
)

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

const batchDestroyAnyLocked = computed(() =>
  selectedInstances.value.some((i) => i.protection_locked),
)

const dangerAllowDestroy = computed(() => {
  if (myQuota.value && myQuota.value.allow_destroy === false) {
    return false
  }
  return true
})

async function loadAuxiliaryContext() {
  const tasks: Promise<void>[] = []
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
    selectedIds.value = selectedIds.value.filter((id) => res.items.some((i) => i.id === id))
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

async function applyFilters() {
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
  cursorHistory.value = []
  await loadInstances(undefined, true)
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
}

function toggleSelectOne(id: string, checked: boolean) {
  if (checked) {
    if (!selectedIds.value.includes(id)) selectedIds.value.push(id)
  } else {
    selectedIds.value = selectedIds.value.filter((item) => item !== id)
  }
}

function actionLabel(action: ApiSchemas['InstanceActionType']): string {
  const map: Record<ApiSchemas['InstanceActionType'], string> = {
    start: '开机',
    stop: '关机',
    reboot: 'RebootInstance 重启',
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
    notice.value = `已提交「${inst.alias}」${actionLabel(action)}任务（${res.job_id || res.status_url}）。`
    announceStatus(notice.value, 'polite')
    await loadInstances(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function openBatchPreview(explicitAction?: ApiSchemas['InstanceActionType']) {
  if (isReadonly.value || selectedIds.value.length === 0) return
  if (explicitAction) {
    batchAction.value = explicitAction
  }
  localError.value = null
  batchBusy.value = true
  try {
    const params: Record<string, unknown> = {}
    if (batchAction.value === 'apply_policy' && batchPolicyId.value) {
      params.policy_id = batchPolicyId.value
    }
    batchPreview.value = await computeApi.previewBatch({
      action: batchAction.value,
      instance_ids: selectedIds.value,
      params,
      sequential: batchSequential.value,
    })
    batchPreviewOpen.value = true
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    batchBusy.value = false
  }
}

async function proceedFromBatchPreview() {
  if (isReadonly.value || selectedIds.value.length === 0) return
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
        instance_ids: selectedIds.value,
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
          const disksRes = await computeApi.listDisks({ limit: 100 }).catch(() => ({ items: [] as ApiSchemas['DiskItem'][] }))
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

onMounted(async () => {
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
})
</script>

<template>
  <div class="cp-compute-page" data-testid="instances-view">
    <header class="cp-compute-header">
      <div class="cp-compute-title-group">
        <h1>服务器列表与批量操作</h1>
        <p class="cp-compute-subtitle">
          支持跨账号/区域/标签/Owner/状态/熔断筛选与安全批量控制；严格隔离「仅移除监控」与「永久销毁 AWS 实例」。
        </p>
      </div>
      <div class="cp-compute-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="实例状态" />
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          :disabled="refreshing"
          data-testid="refresh-instances-btn"
          @click="loadInstances(currentCursor, true)"
        >
          {{ refreshing ? '刷新中…' : '↻ 刷新列表' }}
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
              class="cp-btn cp-btn-primary"
              data-testid="create-instance-link"
            >
              ＋ 创建服务器
            </RouterLink>
            <button
              v-else
              type="button"
              class="cp-btn cp-btn-primary"
              disabled
              :aria-describedby="describedBy"
              :title="title"
              data-testid="create-instance-disabled-btn"
            >
              ＋ 创建服务器
            </button>
          </template>
        </DisabledActionHint>
      </div>
    </header>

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

    <!-- Quota Banner -->
    <section
      v-if="myQuota"
      class="cp-card cp-quota-banner"
      aria-label="当前配额与额度摘要"
      data-testid="instances-quota-banner"
    >
      <div class="cp-chip-list">
        <span class="cp-badge cp-badge-primary">
          实例配额：已用 {{ myQuota.instances.used }} / 预留 {{ myQuota.instances.reserved }} / 上限 {{ myQuota.instances.limit }}（剩余 {{ myQuota.instances.remaining }}）
        </span>
        <span class="cp-badge">
          今日创建剩余：{{ myQuota.daily_creates.remaining }} / {{ myQuota.daily_creates.limit }}
        </span>
        <span class="cp-badge">
          月流量配额：剩余 {{ formatBytes(myQuota.monthly_traffic_bytes.remaining) }}
        </span>
        <span v-if="myQuota.monthly_budget" class="cp-badge">
          月预算上限：{{ formatMoney(myQuota.monthly_budget) }}
        </span>
        <span
          class="cp-badge"
          :class="myQuota.allow_destroy ? 'cp-badge-success' : 'cp-badge-warning'"
        >
          销毁权限：{{ myQuota.allow_destroy ? '允许（仍受保护锁与重认证约束）' : '已禁止销毁' }}
        </span>
      </div>
      <RouterLink to="/settings/quotas" class="cp-btn cp-btn-sm">
        查看完整配额
      </RouterLink>
    </section>

    <!-- Multi-dimensional Filters -->
    <section class="cp-card" aria-label="多维筛选与排序" data-testid="instances-filter-card">
      <form class="cp-filter-bar" @submit.prevent="applyFilters">
        <div class="cp-field-group">
          <label for="filter-account">云账号</label>
          <select id="filter-account" v-model="filters.account_id" class="cp-select" data-testid="filter-account">
            <option value="">全部授权账号</option>
            <option v-for="acc in accounts" :key="acc.id" :value="acc.id">
              {{ acc.alias }}
            </option>
          </select>
        </div>

        <div class="cp-field-group">
          <label for="filter-region">区域</label>
          <select id="filter-region" v-model="filters.region" class="cp-select" data-testid="filter-region">
            <option value="">全部区域</option>
            <option v-for="reg in regionOptions" :key="reg" :value="reg">
              {{ reg }}
            </option>
          </select>
        </div>

        <div class="cp-field-group">
          <label for="filter-state">运行状态</label>
          <select id="filter-state" v-model="filters.state" class="cp-select" data-testid="filter-state">
            <option value="">全部状态</option>
            <option value="running">运行中 (running)</option>
            <option value="stopped">已关机 (stopped)</option>
            <option value="pending">创建/启动中 (pending)</option>
            <option value="unmonitored">已移除监控 (unmonitored)</option>
            <option value="unknown">状态未知 (unknown)</option>
          </select>
        </div>

        <div class="cp-field-group">
          <label for="filter-ip">IP 地址</label>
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
          <label for="filter-q">名称 / 别名 / 云端名</label>
          <input
            id="filter-q"
            v-model="filters.q"
            type="search"
            class="cp-input"
            placeholder="搜索实例别名或云端标识"
            data-testid="filter-q"
          />
        </div>

        <div class="cp-field-group">
          <label for="filter-tag">标签筛选 (key=value)</label>
          <input
            id="filter-tag"
            v-model="filters.tag"
            type="text"
            class="cp-input"
            placeholder="例如 env=prod"
            data-testid="filter-tag"
          />
        </div>

        <div v-if="isSuperAdmin" class="cp-field-group">
          <label for="filter-owner">归属用户 (Owner)</label>
          <select id="filter-owner" v-model="filters.owner_user_id" class="cp-select" data-testid="filter-owner">
            <option value="">全部用户</option>
            <option v-for="u in users" :key="u.id" :value="u.id">
              {{ u.display_name || u.username }} ({{ u.role }})
            </option>
          </select>
        </div>

        <div class="cp-field-group">
          <label for="filter-sort">排序方式</label>
          <div style="display: flex; gap: 6px;">
            <select id="filter-sort" v-model="filters.sort_by" class="cp-select" data-testid="filter-sort-by">
              <option value="created_at">创建时间</option>
              <option value="alias">实例别名</option>
              <option value="state">运行状态</option>
              <option value="region">区域</option>
              <option value="traffic_used_bytes">已用流量</option>
              <option value="expires_at">到期时间</option>
            </select>
            <select v-model="filters.sort_dir" class="cp-select" aria-label="排序方向" data-testid="filter-sort-dir">
              <option value="desc">降序</option>
              <option value="asc">升序</option>
            </select>
          </div>
        </div>

        <div class="cp-field-group">
          <label class="cp-check-label">
            <input v-model="filters.breaker_only" type="checkbox" data-testid="filter-breaker-only" />
            <span>仅显示触发熔断锁实例</span>
          </label>
        </div>

        <div class="cp-row-actions">
          <button type="submit" class="cp-btn cp-btn-primary" data-testid="apply-filters-btn">
            应用筛选
          </button>
          <button type="button" class="cp-btn" data-testid="reset-filters-btn" @click="resetFilters">
            重置
          </button>
        </div>
      </form>
    </section>

    <!-- Batch Actions Bar -->
    <section
      class="cp-card"
      aria-label="批量操作栏"
      data-testid="batch-actions-bar"
    >
      <div class="cp-compute-header">
        <div>
          <strong>批量操作</strong>
          <p class="cp-field-help">
            已选中 <strong>{{ selectedIds.length }}</strong> 台实例。所有批量动作均先预览可操作性及不可执行原因。
          </p>
        </div>

        <DisabledActionHint
          id="batch-actions-readonly-hint"
          :disabled="isReadonly"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, disabled }">
            <div class="cp-row-actions" :aria-describedby="describedBy">
              <select
                v-model="batchAction"
                class="cp-select"
                style="width: auto; min-width: 170px;"
                aria-label="选择批量运维动作"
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

              <select
                v-if="batchAction === 'apply_policy'"
                v-model="batchPolicyId"
                class="cp-select"
                style="width: auto; min-width: 170px;"
                aria-label="选择流量策略"
                :disabled="disabled"
              >
                <option value="">选择流量规则…</option>
                <option v-for="rule in trafficRules" :key="rule.id" :value="rule.id">
                  {{ rule.scope_type }} / {{ rule.action_mode }} ({{ rule.id }})
                </option>
              </select>

              <label class="cp-check-label">
                <input v-model="batchSequential" type="checkbox" :disabled="disabled" />
                <span>串行执行</span>
              </label>

              <button
                type="button"
                class="cp-btn cp-btn-primary"
                :disabled="disabled || selectedIds.length === 0 || batchBusy"
                data-testid="batch-preview-btn"
                @click="openBatchPreview()"
              >
                预览并执行批量操作
              </button>

              <!-- Strictly separated unmonitor vs destroy batch triggers -->
              <button
                type="button"
                class="cp-btn cp-btn-warning"
                :disabled="disabled || selectedIds.length === 0 || batchBusy"
                data-testid="batch-unmonitor-btn"
                @click="openBatchPreview('remove_monitoring')"
              >
                仅移除监控
              </button>

              <button
                type="button"
                class="cp-btn cp-btn-danger"
                :disabled="disabled || selectedIds.length === 0 || batchBusy || !dangerAllowDestroy"
                data-testid="batch-destroy-btn"
                @click="openBatchPreview('destroy')"
              >
                永久销毁 AWS 云端实例
              </button>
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
          <p class="cp-field-help">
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

      <div class="cp-table-wrap" style="margin-top: 10px;">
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

    <!-- Instances Table (Desktop) & Cards (Mobile <768px) -->
    <section class="cp-card" aria-label="服务器列表">
      <div v-if="loading" class="cp-loading-box" role="status">
        正在加载服务器列表…
      </div>

      <div v-else-if="filteredInstances.length === 0" class="cp-empty-state" data-testid="instances-empty">
        未找到符合当前筛选条件的服务器实例。
      </div>

      <template v-else>
        <!-- Desktop Table -->
        <div class="cp-table-wrap">
          <table class="cp-table" data-testid="instances-table">
            <thead>
              <tr>
                <th>
                  <input
                    type="checkbox"
                    aria-label="全选当前页实例"
                    :checked="allVisibleSelected"
                    :disabled="isReadonly"
                    @change="toggleSelectAll(($event.target as HTMLInputElement).checked)"
                  />
                </th>
                <th>实例名称 / 归属</th>
                <th>账号与区域</th>
                <th>状态 / 锁 / 倒计时</th>
                <th>公网与内网地址</th>
                <th>本月流量用量</th>
                <th>操作区（监控移除与销毁严格分离）</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="inst in filteredInstances" :key="inst.id" :data-testid="`instance-row-${inst.id}`">
                <td>
                  <input
                    type="checkbox"
                    :aria-label="`选择实例 ${inst.alias}`"
                    :checked="selectedIds.includes(inst.id)"
                    :disabled="isReadonly"
                    :data-testid="`select-instance-${inst.id}`"
                    @change="toggleSelectOne(inst.id, ($event.target as HTMLInputElement).checked)"
                  />
                </td>
                <td>
                  <div>
                    <RouterLink :to="`/instances/${inst.id}`" style="font-weight: 600;">
                      {{ inst.alias }}
                    </RouterLink>
                  </div>
                  <div class="cp-field-help">
                    <code>{{ inst.cloud_name }}</code> · {{ inst.platform === 'windows' ? 'Windows' : 'Linux' }} · gen={{ inst.generation }}
                  </div>
                  <div class="cp-field-help">
                    Owner: {{ inst.owner_username || inst.owner_user_id }}
                  </div>
                  <div v-if="inst.tags && Object.keys(inst.tags).length > 0" class="cp-chip-list" style="margin-top: 4px;">
                    <span v-for="(val, key) in inst.tags" :key="key" class="cp-badge">
                      {{ key }}={{ val }}
                    </span>
                  </div>
                </td>
                <td>
                  <div>{{ inst.account_alias }}</div>
                  <div class="cp-field-help">{{ inst.region }} / {{ inst.availability_zone }}</div>
                  <div class="cp-field-help">{{ inst.bundle_id }}</div>
                </td>
                <td>
                  <div class="cp-chip-list">
                    <span :class="instanceStateMeta(inst.state).badgeClass" :data-testid="`state-badge-${inst.id}`">
                      {{ instanceStateMeta(inst.state).label }}
                    </span>
                    <span v-if="!inst.monitored" class="cp-badge cp-badge-warning">
                      未纳管监控
                    </span>
                    <span
                      v-for="lock in inst.active_lock_types"
                      :key="lock"
                      :class="lockTypeMeta(lock).badgeClass"
                      :data-testid="`lock-badge-${inst.id}-${lock}`"
                    >
                      {{ lockTypeMeta(lock).label }}
                    </span>
                    <span
                      v-if="activeBreakerByInstance.has(inst.id) && !inst.active_lock_types.includes('breaker')"
                      class="cp-badge cp-badge-danger"
                    >
                      熔断锁 ({{ activeBreakerByInstance.get(inst.id)?.status }})
                    </span>
                    <span
                      v-if="activeCountdownByInstance.has(inst.id)"
                      class="cp-badge cp-badge-danger"
                      :data-testid="`countdown-badge-${inst.id}`"
                    >
                      待销毁：{{ formatUtcDateTime(activeCountdownByInstance.get(inst.id)?.execute_after) }}
                    </span>
                  </div>
                  <div class="cp-field-help" style="margin-top: 4px;">
                    保护锁：{{ inst.protection_locked ? '已开启' : '未锁定' }}
                  </div>
                </td>
                <td>
                  <div>
                    IPv4: <code>{{ inst.public_ipv4 || '无' }}</code>
                    <span v-if="inst.is_static_ip" class="cp-badge cp-badge-primary" style="margin-left: 4px;">静态</span>
                  </div>
                  <div class="cp-field-help">私网: {{ inst.private_ipv4 || '—' }}</div>
                  <div v-if="inst.ipv6_addresses?.length" class="cp-field-help">
                    IPv6: {{ inst.ipv6_addresses[0] }}
                  </div>
                </td>
                <td>
                  <div>{{ formatBytes(inst.traffic_used_bytes ?? 0) }} / {{ formatBytes(inst.traffic_quota_bytes) }}</div>
                  <div class="cp-field-help">到期：{{ formatUtcDateTime(inst.expires_at) }}</div>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <RouterLink :to="`/instances/${inst.id}`" class="cp-btn cp-btn-sm">
                      详情
                    </RouterLink>

                    <DisabledActionHint
                      :id="`start-hint-${inst.id}`"
                      :disabled="isStartDisabled(inst)"
                      :reason-code="isReadonly ? 'READONLY_OR_INSUFFICIENT_SCOPE' : 'TRAFFIC_BREAKER_LOCKED'"
                    >
                      <template #default="{ describedBy, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :disabled="disabled || inst.state === 'running'"
                          :aria-describedby="describedBy"
                          :data-testid="`action-start-${inst.id}`"
                          @click="runSingleAction(inst, 'start')"
                        >
                          开机
                        </button>
                      </template>
                    </DisabledActionHint>

                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :disabled="isReadonly || inst.state === 'stopped'"
                      :data-testid="`action-stop-${inst.id}`"
                      @click="runSingleAction(inst, 'stop')"
                    >
                      关机
                    </button>

                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :disabled="isReadonly"
                      :data-testid="`action-reboot-${inst.id}`"
                      @click="runSingleAction(inst, 'reboot')"
                    >
                      重启
                    </button>

                    <DisabledActionHint
                      :id="`rotate-hint-${inst.id}`"
                      :disabled="isRotateIpDisabled(inst)"
                      :reason-code="isReadonly ? 'READONLY_OR_INSUFFICIENT_SCOPE' : 'STATIC_IP_OR_IPV6_ONLY'"
                    >
                      <template #default="{ describedBy, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :data-testid="`action-rotate-ip-${inst.id}`"
                          @click="runSingleAction(inst, 'rotate_ip')"
                        >
                          换 IP
                        </button>
                      </template>
                    </DisabledActionHint>
                  </div>

                  <!-- Strictly isolated unmonitor vs destroy actions -->
                  <div class="cp-row-actions" style="margin-top: 6px; padding-top: 6px; border-top: 1px dashed var(--cp-border);">
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-warning"
                      :disabled="isReadonly || !inst.monitored"
                      :data-testid="`action-unmonitor-${inst.id}`"
                      @click="runSingleAction(inst, 'remove_monitoring')"
                    >
                      仅移除监控
                    </button>

                    <DisabledActionHint
                      :id="`destroy-hint-${inst.id}`"
                      :disabled="isReadonly || inst.protection_locked || !dangerAllowDestroy"
                      :reason-code="isReadonly ? 'READONLY_OR_INSUFFICIENT_SCOPE' : 'PROTECTION_LOCKED'"
                    >
                      <template #default="{ describedBy, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-danger"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :data-testid="`action-destroy-${inst.id}`"
                          @click="runSingleAction(inst, 'destroy')"
                        >
                          永久销毁 AWS 实例
                        </button>
                      </template>
                    </DisabledActionHint>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- Mobile Cards (<768px) -->
        <div class="cp-mobile-cards" data-testid="instances-mobile-cards">
          <article
            v-for="inst in filteredInstances"
            :key="inst.id"
            class="cp-mobile-card"
            :data-testid="`instance-card-${inst.id}`"
          >
            <div class="cp-mobile-card-row">
              <label class="cp-check-label">
                <input
                  type="checkbox"
                  :checked="selectedIds.includes(inst.id)"
                  :disabled="isReadonly"
                  @change="toggleSelectOne(inst.id, ($event.target as HTMLInputElement).checked)"
                />
                <strong>{{ inst.alias }}</strong>
              </label>
              <span :class="instanceStateMeta(inst.state).badgeClass">
                {{ instanceStateMeta(inst.state).label }}
              </span>
            </div>
            <div class="cp-mobile-card-row">
              <span>{{ inst.account_alias }} · {{ inst.region }}</span>
              <code>{{ inst.public_ipv4 || '无公网IPv4' }}</code>
            </div>
            <div class="cp-chip-list">
              <span
                v-for="lock in inst.active_lock_types"
                :key="lock"
                :class="lockTypeMeta(lock).badgeClass"
              >
                {{ lockTypeMeta(lock).label }}
              </span>
              <span v-if="activeCountdownByInstance.has(inst.id)" class="cp-badge cp-badge-danger">
                待销毁倒计时中
              </span>
            </div>
            <div class="cp-row-actions">
              <RouterLink :to="`/instances/${inst.id}`" class="cp-btn cp-btn-sm">
                详情
              </RouterLink>
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :disabled="isStartDisabled(inst) || inst.state === 'running'"
                @click="runSingleAction(inst, 'start')"
              >
                开机
              </button>
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :disabled="isReadonly || inst.state === 'stopped'"
                @click="runSingleAction(inst, 'stop')"
              >
                关机
              </button>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-warning"
                :disabled="isReadonly || !inst.monitored"
                @click="runSingleAction(inst, 'remove_monitoring')"
              >
                仅移除监控
              </button>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-danger"
                :disabled="isReadonly || inst.protection_locked || !dangerAllowDestroy"
                @click="runSingleAction(inst, 'destroy')"
              >
                永久销毁 AWS 实例
              </button>
            </div>
          </article>
        </div>

        <div class="cp-pagination-bar">
          <span class="cp-field-help">
            当前显示 {{ filteredInstances.length }} 条{{ pagination.total_count !== undefined && pagination.total_count !== null ? ` / 共 ${pagination.total_count} 条` : '' }}
          </span>
          <div class="cp-row-actions">
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="cursorHistory.length === 0"
              data-testid="prev-page-btn"
              @click="goPrevPage"
            >
              上一页
            </button>
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="!pagination.has_more"
              data-testid="next-page-btn"
              @click="goNextPage"
            >
              下一页
            </button>
          </div>
        </div>
      </template>
    </section>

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
          :class="batchPreview.action === 'destroy' ? 'cp-notice-danger' : batchPreview.action === 'remove_monitoring' ? 'cp-notice-warning' : 'cp-notice-primary'"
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
            :class="batchPreview.action === 'destroy' ? 'cp-btn-danger' : batchPreview.action === 'remove_monitoring' ? 'cp-btn-warning' : 'cp-btn-primary'"
            :disabled="batchPreview.eligible_count === 0 || batchBusy"
            data-testid="confirm-batch-preview-btn"
            @click="proceedFromBatchPreview"
          >
            {{ batchPreview.action === 'destroy' ? '下一步：进入销毁高危确认' : batchPreview.action === 'remove_monitoring' ? '下一步：确认移除监控' : '确认提交批量执行' }}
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

