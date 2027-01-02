<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { announceStatus, subscribeSseEvents, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal, { type ConfirmDangerPayload } from '@/shell/ConfirmDangerModal.vue'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import TrafficSubnav from '../components/TrafficSubnav.vue'
import { acquireTrafficConfirmationToken, ensureTrafficReauth, trafficApi } from '../api'
import {
  DESTRUCTION_STATE_META,
  TRIGGER_PATH_LABELS,
  formatLocalDateTime,
  formatRemainingCountdown,
  formatUtcDateTime,
  type DestructionState,
} from '../helpers'
import '../traffic.css'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)
const isReadonly = computed(() => auth.isReadonly.value)
const userTimezone = computed(() => auth.state.user?.timezone ?? null)

const loading = ref(true)
const mutating = ref(false)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const conflictNotice = ref<string | null>(null)
const actionFeedback = ref<string | null>(null)
const nowMs = ref(Date.now())

const countdowns = ref<ApiSchemas['DestructionCountdown'][]>([])
const instances = ref<ApiSchemas['InstanceSummary'][]>([])
const maintenanceLocks = ref<ApiSchemas['MaintenanceLock'][]>([])
const stateFilter = ref<'all' | DestructionState>('all')

const extendMinutes = ref<number>(30)
const extendReason = ref<string>('')

const pendingAction = ref<{
  kind: 'cancel' | 'extend' | 'force_destroy'
  countdown: ApiSchemas['DestructionCountdown']
  instance: ApiSchemas['InstanceSummary'] | null
} | null>(null)

let tickerTimer: ReturnType<typeof setInterval> | null = null
let unsubscribeSse: (() => void) | null = null
let loadSeq = 0

const instanceMap = computed(() => {
  const m = new Map<string, ApiSchemas['InstanceSummary']>()
  for (const inst of instances.value) m.set(inst.id, inst)
  return m
})

const activeMaintenanceMap = computed(() => {
  const m = new Map<string, ApiSchemas['MaintenanceLock'][]>()
  for (const lock of maintenanceLocks.value) {
    if (!lock.active) continue
    const list = m.get(lock.instance_id) ?? []
    list.push(lock)
    m.set(lock.instance_id, list)
  }
  return m
})

const filteredCountdowns = computed(() => {
  if (stateFilter.value === 'all') return countdowns.value
  return countdowns.value.filter((c) => c.status === stateFilter.value)
})

const urgentCount = computed(
  () =>
    countdowns.value.filter(
      (c) =>
        c.status === 'countdown_waiting' &&
        formatRemainingCountdown(c.execute_after, nowMs.value).isUrgent,
    ).length,
)

function getInstanceLocks(instanceId: string): ApiSchemas['MaintenanceLock'][] {
  return activeMaintenanceMap.value.get(instanceId) ?? []
}

function hasMaintenanceBlock(instanceId: string): boolean {
  const activeMaint = getInstanceLocks(instanceId)
  const inst = instanceMap.value.get(instanceId)
  return (
    activeMaint.length > 0 ||
    Boolean(inst?.active_lock_types.includes('maintenance')) ||
    Boolean(inst?.active_lock_types.includes('manual_stop'))
  )
}

function getCancelDisabled(c: ApiSchemas['DestructionCountdown']): {
  disabled: boolean
  reasonCode?: 'READONLY_OR_INSUFFICIENT_SCOPE'
  reason?: string
} {
  if (isReadonly.value) {
    return { disabled: true, reasonCode: 'READONLY_OR_INSUFFICIENT_SCOPE' }
  }
  const meta = DESTRUCTION_STATE_META[c.status]
  if (!meta.cancellable) {
    return {
      disabled: true,
      reason: meta.irreversible
        ? `当前状态 ${c.status} 已进入不可逆阶段或终态，拒绝宣称已取消，请核验云端结果`
        : `当前状态 ${c.status} 不可执行取消`,
    }
  }
  return { disabled: false }
}

function getExtendDisabled(c: ApiSchemas['DestructionCountdown']): {
  disabled: boolean
  reasonCode?: 'READONLY_OR_INSUFFICIENT_SCOPE'
  reason?: string
} {
  if (isReadonly.value) {
    return { disabled: true, reasonCode: 'READONLY_OR_INSUFFICIENT_SCOPE' }
  }
  const meta = DESTRUCTION_STATE_META[c.status]
  if (!meta.extendable) {
    return {
      disabled: true,
      reason: `仅倒计时等待中 (countdown_waiting) 支持延期（当前：${c.status}）`,
    }
  }
  return { disabled: false }
}

function getForceDestroyDisabled(c: ApiSchemas['DestructionCountdown']): {
  disabled: boolean
  reasonCode?: 'READONLY_OR_INSUFFICIENT_SCOPE' | 'PROTECTION_LOCKED'
  reason?: string
} {
  if (isReadonly.value) {
    return { disabled: true, reasonCode: 'READONLY_OR_INSUFFICIENT_SCOPE' }
  }
  const inst = instanceMap.value.get(c.instance_id)
  if (hasMaintenanceBlock(c.instance_id)) {
    return {
      disabled: true,
      reason: '实例存在有效维护锁或人工停机锁，禁止立即强制销毁，请先到自动化锁管理解除',
    }
  }
  if (inst?.protection_locked) {
    return { disabled: true, reasonCode: 'PROTECTION_LOCKED' }
  }
  if (!isAdmin.value && inst && !inst.auto_destroy_authorized) {
    return {
      disabled: true,
      reason: '当前实例未授予销毁资格或缺少管理员授权',
    }
  }
  const meta = DESTRUCTION_STATE_META[c.status]
  if (meta.irreversible || c.status === 'cancelled' || c.status === 'snapshot_failed_aborted') {
    return {
      disabled: true,
      reason: `当前状态 ${c.status} 不可执行立即销毁`,
    }
  }
  return { disabled: false }
}

async function loadCountdowns() {
  const seq = ++loadSeq
  loading.value = true
  localError.value = null
  try {
    const [cdRes, instRes, maintRes] = await Promise.all([
      trafficApi.listDestructionCountdowns({
        limit: 100,
        sort_by: 'execute_after',
        sort_dir: 'asc',
      }),
      trafficApi.listInstances({ limit: 100 }),
      trafficApi.listMaintenanceLocks({ limit: 100 }),
    ])
    if (seq !== loadSeq) return
    countdowns.value = cdRes.items
    instances.value = instRes.items
    maintenanceLocks.value = maintRes.items
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (seq !== loadSeq) return
    if (err instanceof ApiError) localError.value = err
  } finally {
    if (seq === loadSeq) {
      loading.value = false
    }
  }
}

function openActionModal(
  kind: 'cancel' | 'extend' | 'force_destroy',
  countdown: ApiSchemas['DestructionCountdown'],
) {
  conflictNotice.value = null
  localError.value = null
  pendingAction.value = {
    kind,
    countdown,
    instance: instanceMap.value.get(countdown.instance_id) ?? null,
  }
}

function isConcurrencyConflictError(err: ApiError): boolean {
  const codeLower = err.code.toLowerCase()
  return (
    err.status === 409 ||
    codeLower.includes('conflict') ||
    codeLower.includes('version') ||
    codeLower.includes('generation')
  )
}

async function handleConfirmed(payload: ConfirmDangerPayload) {
  const act = pendingAction.value
  if (!act || mutating.value) return
  mutating.value = true
  localError.value = null
  conflictNotice.value = null
  actionFeedback.value = null
  try {
    const c = act.countdown
    const inst = act.instance
    const resources: ApiSchemas['ResourceGenerationRef'][] = [
      {
        resource_type: 'instance',
        resource_id: c.instance_id,
        generation: c.instance_generation,
      },
    ]

    if (act.kind === 'cancel') {
      const token = await acquireTrafficConfirmationToken({
        action: 'destruction_countdown.cancel',
        actionLabel: `原子取消待销毁倒计时 ${c.id}`,
        resources,
        params: {
          countdown_id: c.id,
          expected_version: c.version,
          instance_id: c.instance_id,
          instance_generation: c.instance_generation,
        },
      })
      if (!token) {
        mutating.value = false
        return
      }
      const updated = await trafficApi.cancelDestructionCountdown(c.id, token)
      actionFeedback.value = `已原子取消倒计时 ${updated.id}（状态：${updated.status}），同代次触发事件已抑制重入`
    } else if (act.kind === 'extend') {
      const mins = Math.max(5, Math.min(10080, Math.trunc(extendMinutes.value || 30)))
      const body: ApiSchemas['ExtendCountdownRequest'] = {
        extend_minutes: mins,
        expected_version: c.version,
        reason: extendReason.value.trim() || null,
      }
      const token = await acquireTrafficConfirmationToken({
        action: 'destruction_countdown.extend',
        actionLabel: `延长待销毁倒计时 ${c.id}`,
        resources,
        params: { countdown_id: c.id, ...body },
      })
      if (!token) {
        mutating.value = false
        return
      }
      const updated = await trafficApi.extendDestructionCountdown(c.id, body, token)
      actionFeedback.value = `已延长倒计时 ${updated.id} ${mins} 分钟，新截止时间：${formatUtcDateTime(updated.execute_after)}`
      extendReason.value = ''
    } else {
      const body: ApiSchemas['InstanceActionRequest'] = {
        action: 'destroy',
        expected_generation: inst?.generation ?? c.instance_generation,
        snapshot_before_destroy: payload.createSnapshotFirst,
        cleanup_dns: payload.cleanupManagedDns,
        cleanup_static_ip: payload.cleanupStaticIp,
        cleanup_disk_ids: [],
        reason: `manual_force_destroy_from_countdown:${c.id}`,
      }
      const token = await acquireTrafficConfirmationToken({
        action: 'destroy',
        actionLabel: `立即手动销毁实例 ${inst?.alias || c.instance_id}`,
        resources,
        params: {
          instance_id: c.instance_id,
          priority_lane: 'protection_critical',
          snapshot_before_destroy: body.snapshot_before_destroy,
          cleanup_dns: body.cleanup_dns,
          cleanup_static_ip: body.cleanup_static_ip,
          cleanup_disk_ids: [],
          reason: body.reason ?? null,
        },
      })
      if (!token) {
        mutating.value = false
        return
      }
      const accepted = await trafficApi.executeInstanceDestroy(c.instance_id, body, token)
      actionFeedback.value = `已提交手动销毁任务 (${accepted.job_id ?? accepted.status})，系统将按 VM-03 核验后执行`
    }

    pendingAction.value = null
    announceStatus(actionFeedback.value, 'polite')
    await loadCountdowns()
  } catch (err) {
    pendingAction.value = null
    if (err instanceof ApiError) {
      localError.value = err
      if (isConcurrencyConflictError(err)) {
        conflictNotice.value =
          `并发版本或资源代次冲突（${err.code}）：倒计时状态或实例代次（generation）已变更，旧确认已作废并已刷新最新服务端状态。`
        announceStatus(conflictNotice.value, 'assertive')
        await loadCountdowns()
      }
    }
  } finally {
    mutating.value = false
  }
}

function handleVisibilityChange() {
  if (typeof document !== 'undefined' && document.visibilityState === 'visible') {
    nowMs.value = Date.now()
    void loadCountdowns()
  }
}

onMounted(() => {
  void loadCountdowns()
  tickerTimer = setInterval(() => {
    nowMs.value = Date.now()
  }, 1000)
  unsubscribeSse = subscribeSseEvents((evt) => {
    if (evt.event_type === 'countdown.updated') {
      void loadCountdowns()
    }
  })
  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', handleVisibilityChange)
  }
})

onBeforeUnmount(() => {
  if (tickerTimer !== null) {
    clearInterval(tickerTimer)
    tickerTimer = null
  }
  unsubscribeSse?.()
  if (typeof document !== 'undefined') {
    document.removeEventListener('visibilitychange', handleVisibilityChange)
  }
})
</script>

<template>
  <section class="cp-page cp-traffic-page" aria-label="待销毁倒计时">
    <PageHeader
      title="待销毁倒计时"
      :count="!loading ? filteredCountdowns.length : null"
      count-label="倒计时记录数量"
      subtitle="展示全部 12 种销毁状态、实时剩余倒计时（UTC + 本地时间）、预告回执 ID 与 CAS 版本校验原子取消/延期。"
      :show-search-link="true"
      :show-bell-link="true"
    >
      <template #badge>
        <span class="cp-badge cp-badge-primary">NET-03 / VM-03 12 态倒计时</span>
        <DataFreshnessBadge :updated-at="updatedAt" :timezone="userTimezone ?? undefined" />
      </template>
      <template #actions>
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          :disabled="loading"
          :aria-busy="loading"
          @click="loadCountdowns"
        >
          <CpIcon name="refresh" :size="15" />
          <span>刷新倒计时</span>
        </button>
      </template>
      <template #below>
        <TrafficSubnav />
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" allow-retry @retry="loadCountdowns" @dismiss="localError = null" />

    <div
      v-if="conflictNotice"
      class="cp-notice-box cp-notice-warning"
      role="alert"
      aria-live="assertive"
      data-testid="countdown-conflict-notice"
    >
      <strong>并发状态变化提示：</strong>{{ conflictNotice }}
      <RouterLink to="/automation/jobs" style="margin-left: 8px; font-weight: 600">
        前往任务中心核验 →
      </RouterLink>
    </div>

    <div
      v-if="urgentCount > 0"
      class="cp-notice-box cp-notice-danger"
      role="alert"
      aria-live="assertive"
      data-testid="urgent-countdown-alert"
    >
      <strong>紧急预警：</strong>
      当前有 {{ urgentCount }} 个实例的待销毁倒计时剩余不足 5 分钟！请在进入 <code>committing</code> 不可逆提交前及时取消或延期。
    </div>

    <div
      v-if="actionFeedback"
      class="cp-notice-box cp-notice-success"
      role="status"
      aria-live="polite"
      data-testid="countdown-action-feedback"
    >
      {{ actionFeedback }}
    </div>

    <!-- Filter & 12-state legend -->
    <div class="cp-card">
      <div class="cp-filter-bar">
        <div class="cp-filter-item cp-field-group">
          <label for="countdown-state-filter">按 12 态销毁状态筛选</label>
          <select
            id="countdown-state-filter"
            v-model="stateFilter"
            class="cp-select"
            data-testid="countdown-state-filter"
          >
            <option value="all">全部状态 (12 态)</option>
            <option v-for="(meta, key) in DESTRUCTION_STATE_META" :key="key" :value="key">
              {{ meta.icon }} {{ meta.label }}
            </option>
          </select>
        </div>

        <div class="cp-filter-item cp-field-group">
          <label for="extend-minutes-input">延期分钟数预设 (5..10080)</label>
          <input
            id="extend-minutes-input"
            v-model.number="extendMinutes"
            type="number"
            min="5"
            max="10080"
            class="cp-input cp-num"
            data-testid="extend-minutes-input"
          />
        </div>

        <div class="cp-filter-item cp-field-group">
          <label for="extend-reason-input">延期原因（可选）</label>
          <input
            id="extend-reason-input"
            v-model="extendReason"
            type="text"
            class="cp-input"
            placeholder="例如：人工检查中"
          />
        </div>
      </div>

      <div class="cp-row-actions" style="margin-top: 12px">
        <span
          v-for="(meta, key) in DESTRUCTION_STATE_META"
          :key="key"
          :class="meta.badgeClass"
          :data-testid="`countdown-legend-${key}`"
        >
          {{ meta.icon }} {{ meta.label }}
        </span>
      </div>
    </div>

    <!-- Countdowns List -->
    <div v-if="loading" class="cp-card" aria-busy="true">
      <div class="cp-form-stack">
        <div v-for="idx in 3" :key="idx" class="cp-skeleton-row" />
      </div>
    </div>

    <EmptyState
      v-else-if="filteredCountdowns.length === 0"
      title="暂无待销毁倒计时记录"
      description="当前没有待执行或历史自动销毁倒计时任务。"
      icon="clock"
    />

    <template v-else>
      <div class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr>
                <th>实例 / 触发路径 / 锁状态</th>
                <th>状态（12 态）& 版本</th>
                <th>实时剩余 & 截止时间 (UTC / 本地)</th>
                <th>预告回执证据</th>
                <th>控制操作</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="c in filteredCountdowns"
                :key="c.id"
                :data-testid="`countdown-row-${c.id}`"
              >
                <td>
                  <strong>{{ instanceMap.get(c.instance_id)?.alias || c.instance_id }}</strong>
                  <div class="cp-field-help cp-num">
                    {{ TRIGGER_PATH_LABELS[c.trigger_path] }} · gen={{ c.instance_generation }}
                    <span v-if="c.snapshot_before_destroy"> · 📸 先快照后销毁</span>
                  </div>
                  <div class="cp-row-actions" style="margin-top: 4px">
                    <span
                      v-if="hasMaintenanceBlock(c.instance_id)"
                      class="cp-badge cp-badge-warning"
                      :data-testid="`maintenance-lock-badge-${c.id}`"
                    >
                      🔧 存在维护/人工停机锁（阻塞提交与强制销毁）
                    </span>
                    <span
                      v-if="instanceMap.get(c.instance_id)?.protection_locked"
                      class="cp-badge cp-badge-success"
                    >
                      🛡 销毁保护锁已开启
                    </span>
                  </div>
                </td>
                <td>
                  <span
                    :class="DESTRUCTION_STATE_META[c.status].badgeClass"
                    :data-testid="`countdown-status-${c.id}`"
                  >
                    {{ DESTRUCTION_STATE_META[c.status].icon }} {{ DESTRUCTION_STATE_META[c.status].label }}
                  </span>
                  <div class="cp-field-help cp-num" style="margin-top: 4px">
                    CAS 版本：<code>v{{ c.version }}</code>
                  </div>
                  <div
                    v-if="c.status === 'unknown_outcome_reconciling' || c.status === 'waiting_manual_verification'"
                    class="cp-field-help"
                    style="margin-top: 4px"
                  >
                    <RouterLink to="/automation/jobs" class="cp-inline-link">
                      前往任务中心核验云端结果 →
                    </RouterLink>
                  </div>
                </td>
                <td>
                  <div
                    class="cp-countdown-timer cp-num"
                    :class="{
                      'cp-countdown-urgent':
                        c.status === 'countdown_waiting' &&
                        formatRemainingCountdown(c.execute_after, nowMs).isUrgent,
                    }"
                    :data-testid="`countdown-remaining-${c.id}`"
                  >
                    {{
                      c.status === 'cancelled' || c.status === 'completed' || c.status === 'snapshot_failed_aborted'
                        ? '已终止'
                        : formatRemainingCountdown(c.execute_after, nowMs).text
                    }}
                  </div>
                  <div class="cp-field-help cp-num" :data-testid="`countdown-deadline-utc-${c.id}`">
                    UTC 截止：{{ formatUtcDateTime(c.execute_after) }}
                  </div>
                  <div class="cp-field-help cp-num" :data-testid="`countdown-deadline-local-${c.id}`">
                    本地时间：{{ formatLocalDateTime(c.execute_after, userTimezone) }}
                  </div>
                </td>
                <td>
                  <div class="cp-num">回执：<code>{{ c.notice_receipt_id }}</code></div>
                  <div class="cp-field-help cp-num">
                    受理：{{ formatUtcDateTime(c.notice_accepted_at) }}
                  </div>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <DisabledActionHint
                      :id="`cancel-cd-${c.id}`"
                      :disabled="getCancelDisabled(c).disabled || mutating"
                      :reason-code="getCancelDisabled(c).reasonCode"
                      :reason="getCancelDisabled(c).reason"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-primary cp-btn-sm"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          :data-testid="`cancel-countdown-btn-${c.id}`"
                          @click="openActionModal('cancel', c)"
                        >
                          原子取消
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      :id="`extend-cd-${c.id}`"
                      :disabled="getExtendDisabled(c).disabled || mutating"
                      :reason-code="getExtendDisabled(c).reasonCode"
                      :reason="getExtendDisabled(c).reason"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          :data-testid="`extend-countdown-btn-${c.id}`"
                          @click="openActionModal('extend', c)"
                        >
                          延长 (+{{ extendMinutes }}m)
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      :id="`force-cd-${c.id}`"
                      :disabled="getForceDestroyDisabled(c).disabled || mutating"
                      :reason-code="getForceDestroyDisabled(c).reasonCode"
                      :reason="getForceDestroyDisabled(c).reason"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-danger cp-btn-sm"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          :data-testid="`force-destroy-btn-${c.id}`"
                          @click="openActionModal('force_destroy', c)"
                        >
                          立即手动销毁
                        </button>
                      </template>
                    </DisabledActionHint>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="cp-mobile-cards">
        <div v-for="c in filteredCountdowns" :key="c.id" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong>{{ instanceMap.get(c.instance_id)?.alias || c.instance_id }}</strong>
            <span :class="DESTRUCTION_STATE_META[c.status].badgeClass">
              {{ DESTRUCTION_STATE_META[c.status].icon }} {{ DESTRUCTION_STATE_META[c.status].label }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span>剩余时间</span>
            <strong class="cp-countdown-timer cp-num">
              {{
                c.status === 'cancelled' || c.status === 'completed' || c.status === 'snapshot_failed_aborted'
                  ? '已终止'
                  : formatRemainingCountdown(c.execute_after, nowMs).text
              }}
            </strong>
          </div>
          <div class="cp-field-help cp-num">
            UTC：{{ formatUtcDateTime(c.execute_after) }} · 本地：{{ formatLocalDateTime(c.execute_after, userTimezone) }}
          </div>
          <div class="cp-field-help cp-num">
            回执：<code>{{ c.notice_receipt_id }}</code> · v{{ c.version }} · gen={{ c.instance_generation }}
          </div>
          <div class="cp-row-actions">
            <button
              type="button"
              class="cp-btn cp-btn-primary cp-btn-sm"
              :disabled="getCancelDisabled(c).disabled || mutating"
              @click="openActionModal('cancel', c)"
            >
              原子取消
            </button>
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="getExtendDisabled(c).disabled || mutating"
              @click="openActionModal('extend', c)"
            >
              延长 (+{{ extendMinutes }}m)
            </button>
            <button
              type="button"
              class="cp-btn cp-btn-danger cp-btn-sm"
              :disabled="getForceDestroyDisabled(c).disabled || mutating"
              @click="openActionModal('force_destroy', c)"
            >
              立即手动销毁
            </button>
          </div>
        </div>
      </div>
    </template>

    <ConfirmDangerModal
      :open="pendingAction !== null"
      :mode="pendingAction?.kind === 'force_destroy' ? 'destroy' : 'high_risk'"
      :title="
        pendingAction?.kind === 'cancel'
          ? '确认原子取消待销毁倒计时'
          : pendingAction?.kind === 'extend'
            ? `确认延长倒计时 (+${extendMinutes} 分钟)`
            : '确认立即手动销毁实例（不可逆高危操作）'
      "
      :resource-name="
        pendingAction?.instance?.alias || pendingAction?.countdown.instance_id || ''
      "
      :resource-arn="pendingAction?.instance?.cloud_arn"
      :generation="pendingAction?.countdown.instance_generation"
      :protection-locked="
        pendingAction?.kind === 'force_destroy'
          ? Boolean(pendingAction?.instance?.protection_locked)
          : false
      "
      :allow-destroy="
        pendingAction?.kind === 'force_destroy'
          ? isAdmin || Boolean(pendingAction?.instance?.auto_destroy_authorized)
          : true
      "
      :impact-summary="
        pendingAction?.kind === 'cancel'
          ? `将执行版本校验（v${pendingAction.countdown.version}）的原子取消，并抑制同代次流量事件再次触发；若已进入 committing，接口将返回 409。`
          : pendingAction?.kind === 'extend'
            ? `将使用版本条件 v${pendingAction.countdown.version} 顺延截止时间 ${extendMinutes} 分钟。`
            : '将按 VM-03 手动销毁流程立即向 AWS 提交不可逆 DeleteInstance（不绕过维护锁与保护锁）。'
      "
      :billing-notice="
        pendingAction?.kind === 'cancel' || pendingAction?.kind === 'extend'
          ? '取消或延长倒计时后实例继续保留并正常按月计费，如需停止计费请手动核查后处理。'
          : '销毁完成后停止后续实例月费，但已产生的超额出站费用与未释放关联静态 IP/磁盘仍可能计费。'
      "
      :loading="mutating"
      @close="pendingAction = null"
      @request-reauth="ensureTrafficReauth('高危操作 5 分钟安全重认证')"
      @confirm="handleConfirmed"
    />
  </section>
</template>

<style scoped>
.cp-inline-link {
  color: var(--cp-primary);
  font-weight: 600;
  text-decoration: none;
}

.cp-inline-link:hover {
  text-decoration: underline;
}
</style>
