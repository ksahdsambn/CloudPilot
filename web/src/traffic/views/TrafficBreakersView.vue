<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { announceStatus, subscribeSseEvents, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import TrafficSubnav from '../components/TrafficSubnav.vue'
import { acquireTrafficConfirmationToken, ensureTrafficReauth, trafficApi } from '../api'
import {
  BREAKER_STATUS_META,
  COMPLETENESS_META,
  formatBpsPercent,
  formatBytesBinary,
  formatBytesDecimal,
  formatUtcDateTime,
  type BreakerLockStatus,
} from '../helpers'
import '../traffic.css'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)
const isReadonly = computed(() => auth.isReadonly.value)

const loading = ref(true)
const mutating = ref(false)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const actionFeedback = ref<string | null>(null)
const createdJobId = ref<string | null>(null)

const locks = ref<ApiSchemas['BreakerLock'][]>([])
const instances = ref<ApiSchemas['InstanceSummary'][]>([])
const reconciliation = ref<ApiSchemas['ReconciliationState'] | null>(null)
const statusFilter = ref<'all' | BreakerLockStatus>('all')
const inspectedTraffic = ref<Record<string, ApiSchemas['InstanceTrafficSummary']>>({})

const pendingAction = ref<{
  kind: 'release' | 'controlled_start'
  lock: ApiSchemas['BreakerLock']
  instance: ApiSchemas['InstanceSummary'] | null
} | null>(null)

let unsubscribeSse: (() => void) | null = null

const instanceMap = computed(() => {
  const m = new Map<string, ApiSchemas['InstanceSummary']>()
  for (const inst of instances.value) m.set(inst.id, inst)
  return m
})

const reconciliationPaused = computed(() => reconciliation.value?.mutations_paused === true)

const filteredLocks = computed(() => {
  if (statusFilter.value === 'all') return locks.value
  return locks.value.filter((l) => l.status === statusFilter.value)
})

function isActionableStatus(status: BreakerLockStatus): boolean {
  return (
    status === 'active' ||
    status === 're_stopping' ||
    status === 'controlled_start_monitoring'
  )
}

function getReleaseDisabledReason(lock: ApiSchemas['BreakerLock']): {
  disabled: boolean
  reasonCode?: 'READONLY_OR_INSUFFICIENT_SCOPE'
  reason?: string
} {
  if (isReadonly.value) {
    return { disabled: true, reasonCode: 'READONLY_OR_INSUFFICIENT_SCOPE' }
  }
  if (reconciliationPaused.value) {
    return {
      disabled: true,
      reason: '系统处于恢复后只读对账冻结期（mutations_paused），请先完成对账并解除写冻结',
    }
  }
  if (!isActionableStatus(lock.status)) {
    return { disabled: true, reason: `当前状态 ${lock.status} 无需或不可执行解锁` }
  }
  return { disabled: false }
}

function getControlledStartDisabledReason(lock: ApiSchemas['BreakerLock']): {
  disabled: boolean
  reasonCode?: 'READONLY_OR_INSUFFICIENT_SCOPE'
  reason?: string
} {
  if (isReadonly.value) {
    return { disabled: true, reasonCode: 'READONLY_OR_INSUFFICIENT_SCOPE' }
  }
  if (!isAdmin.value) {
    return {
      disabled: true,
      reason: '跨月无指标受控单次开机许可（controlled-start）仅超级管理员可签发',
    }
  }
  if (reconciliationPaused.value) {
    return {
      disabled: true,
      reason: '系统处于恢复后只读对账冻结期（mutations_paused），禁止签发受控开机许可',
    }
  }
  if (lock.status !== 'active' && lock.status !== 're_stopping') {
    return {
      disabled: true,
      reason: `仅 active 或 re_stopping 状态可签发受控单次开机许可（当前：${lock.status}）`,
    }
  }
  return { disabled: false }
}

async function inspectSafety(lock: ApiSchemas['BreakerLock']) {
  localError.value = null
  try {
    const summary = await trafficApi.getInstanceTraffic(lock.instance_id, {
      preset: 'this_month',
    })
    inspectedTraffic.value = {
      ...inspectedTraffic.value,
      [lock.id]: summary,
    }
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function loadBreakers() {
  loading.value = true
  localError.value = null
  try {
    const [lockRes, instRes] = await Promise.all([
      trafficApi.listBreakerLocks({
        limit: 100,
        status: statusFilter.value === 'all' ? undefined : statusFilter.value,
      }),
      trafficApi.listInstances({ limit: 100 }),
    ])
    locks.value = lockRes.items
    instances.value = instRes.items

    if (isAdmin.value) {
      try {
        reconciliation.value = await trafficApi.getReconciliationState()
      } catch {
        // Ignore if endpoint is unavailable in constrained environment
      }
    }
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function openConfirmAction(
  kind: 'release' | 'controlled_start',
  lock: ApiSchemas['BreakerLock'],
) {
  const inst = instanceMap.value.get(lock.instance_id) ?? null
  if (!inspectedTraffic.value[lock.id]) {
    try {
      const summary = await trafficApi.getInstanceTraffic(lock.instance_id, {
        preset: 'this_month',
      })
      inspectedTraffic.value = {
        ...inspectedTraffic.value,
        [lock.id]: summary,
      }
    } catch {
      // Allow server-side authoritative validation even if summary pre-check is unavailable
    }
  }
  pendingAction.value = { kind, lock, instance: inst }
}

async function executeConfirmedAction() {
  const act = pendingAction.value
  if (!act || mutating.value) return
  mutating.value = true
  localError.value = null
  actionFeedback.value = null
  createdJobId.value = null
  try {
    if (act.kind === 'release') {
      const token = await acquireTrafficConfirmationToken({
        action: 'traffic_breaker.unlock',
        actionLabel: `安全解锁熔断锁 ${act.lock.id}`,
        resources: [],
        params: {
          id: act.lock.id,
          reason: null,
          new_control_limit_bytes: null,
          threshold_adjusted: false,
        },
      })
      if (!token) {
        mutating.value = false
        return
      }
      const updated = await trafficApi.releaseBreakerLock(act.lock.id, token)
      actionFeedback.value = `熔断锁 ${updated.id} 已安全释放（当前状态：${updated.status}）。注意：若实例存在手动停机锁或维护锁，将保持生效。`
    } else {
      const token = await acquireTrafficConfirmationToken({
        action: 'traffic_breaker.controlled_start',
        actionLabel: `签发跨月受控单次开机许可 ${act.lock.id}`,
        resources: [],
        params: {
          id: act.lock.id,
          reason: null,
        },
      })
      if (!token) {
        mutating.value = false
        return
      }
      const res = await trafficApi.issueControlledStart(act.lock.id, token)
      createdJobId.value = res.job_id ?? null
      actionFeedback.value = `已签发跨月受控单次开机许可 (${res.job_id ?? res.status})；若 15 分钟内未获得完整新账期样本将自动回停并告警。`
    }

    pendingAction.value = null
    announceStatus(actionFeedback.value, 'polite')
    await loadBreakers()
  } catch (err) {
    pendingAction.value = null
    if (err instanceof ApiError) localError.value = err
  } finally {
    mutating.value = false
  }
}

onMounted(() => {
  void loadBreakers()
  unsubscribeSse = subscribeSseEvents((evt) => {
    if (evt.event_type === 'traffic.breaker_updated') {
      void loadBreakers()
    }
  })
})

onBeforeUnmount(() => {
  unsubscribeSse?.()
})
</script>

<template>
  <section class="cp-page cp-traffic-page" aria-label="流量熔断锁管理">
    <PageHeader
      title="流量熔断锁管理"
      :count="!loading ? filteredLocks.length : null"
      count-label="熔断锁记录数量"
      subtitle="熔断锁持久化阻止手动、定时、批量、API 及换 IP 启动；需新账期完整有效样本或调高阈值后完成重认证与安全校验方可解锁。"
      :show-search-link="true"
      :show-bell-link="true"
    >
      <template #badge>
        <span class="cp-badge cp-badge-primary">NET-03 / JOB-02 二级熔断保护</span>
        <DataFreshnessBadge :updated-at="updatedAt" />
      </template>
      <template #actions>
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          :disabled="loading"
          :aria-busy="loading"
          @click="loadBreakers"
        >
          <CpIcon name="refresh" :size="15" />
          <span>刷新熔断锁</span>
        </button>
      </template>
      <template #below>
        <TrafficSubnav />
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" allow-retry @retry="loadBreakers" @dismiss="localError = null" />

    <div
      v-if="reconciliationPaused"
      class="cp-notice-box cp-notice-danger"
      role="alert"
      data-testid="reconciliation-freeze-banner"
    >
      <strong>对账写冻结拦截：</strong>
      系统当前处于恢复后只读对账冻结期（<code>mutations_paused=true</code>，{{ reconciliation?.pause_reason || '需先执行对账核验' }}），
      所有熔断解锁与受控开机操作已暂停。
    </div>

    <div
      v-if="actionFeedback"
      class="cp-notice-box cp-notice-success"
      role="status"
      aria-live="polite"
      data-testid="breaker-action-feedback"
    >
      {{ actionFeedback }}
      <RouterLink v-if="createdJobId" :to="`/automation/jobs/${createdJobId}`" style="margin-left: 8px; font-weight: 600">
        查看受控开机任务 →
      </RouterLink>
    </div>

    <!-- Filter & 6-state legend -->
    <div class="cp-card">
      <div class="cp-filter-bar">
        <div class="cp-filter-item cp-field-group">
          <label for="breaker-status-filter">按 6 态熔断状态筛选</label>
          <select
            id="breaker-status-filter"
            v-model="statusFilter"
            class="cp-select"
            data-testid="breaker-status-filter"
            @change="loadBreakers"
          >
            <option value="all">全部状态</option>
            <option v-for="(meta, key) in BREAKER_STATUS_META" :key="key" :value="key">
              {{ meta.icon }} {{ meta.label }}
            </option>
          </select>
        </div>
      </div>

      <div class="cp-row-actions" style="margin-top: 12px">
        <span
          v-for="(meta, key) in BREAKER_STATUS_META"
          :key="key"
          :class="meta.badgeClass"
          :title="meta.description"
          :data-testid="`breaker-legend-${key}`"
        >
          {{ meta.icon }} {{ meta.label }}
        </span>
      </div>
    </div>

    <!-- Breakers Table + Mobile Cards -->
    <div v-if="loading" class="cp-card" aria-busy="true">
      <div class="cp-form-stack">
        <div v-for="idx in 3" :key="idx" class="cp-skeleton-row" />
      </div>
    </div>

    <EmptyState
      v-else-if="filteredLocks.length === 0"
      title="当前无符合条件的流量熔断锁记录"
      description="所有实例均处于正常状态，或可切换上方 6 态筛选条件查看历史已释放记录。"
      icon="lock"
    />

    <template v-else>
      <div class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr>
                <th>熔断锁 / 实例</th>
                <th>状态（6 态）</th>
                <th>触发证据 & UTC 账期</th>
                <th>配额与样本安全核验</th>
                <th>控制操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="lock in filteredLocks" :key="lock.id" :data-testid="`breaker-row-${lock.id}`">
                <td>
                  <strong>{{ instanceMap.get(lock.instance_id)?.alias || lock.instance_id }}</strong>
                  <div class="cp-field-help">
                    锁 ID：<code>{{ lock.id }}</code> · 规则：<code>{{ lock.rule_id }}</code>
                  </div>
                  <div
                    v-if="
                      instanceMap.get(lock.instance_id)?.active_lock_types.includes('maintenance') ||
                      instanceMap.get(lock.instance_id)?.active_lock_types.includes('manual_stop')
                    "
                    class="cp-field-help"
                    style="color: var(--cp-warning)"
                  >
                    注意：该实例同时存在手动停机/维护锁，解除熔断锁后仍保持停机限制
                  </div>
                </td>
                <td>
                  <span :class="BREAKER_STATUS_META[lock.status].badgeClass" :data-testid="`breaker-status-${lock.id}`">
                    {{ BREAKER_STATUS_META[lock.status].icon }} {{ BREAKER_STATUS_META[lock.status].label }}
                  </span>
                  <div class="cp-field-help cp-num" style="margin-top: 4px">
                    锁定时间：{{ formatUtcDateTime(lock.locked_at) }}
                    <span v-if="lock.released_at"> · 释放：{{ formatUtcDateTime(lock.released_at) }}</span>
                  </div>
                </td>
                <td>
                  <div>UTC 账期：<code>{{ lock.period }}</code></div>
                  <div>触发原因：{{ lock.reason }}</div>
                  <div class="cp-field-help cp-num">
                    证据用量：{{ formatBytesBinary(lock.evidence_used_bytes) }}（{{ formatBytesDecimal(lock.evidence_used_bytes) }}） /
                    阈值：{{ formatBytesBinary(lock.evidence_threshold_bytes) }}
                  </div>
                </td>
                <td>
                  <button
                    type="button"
                    class="cp-btn cp-btn-sm"
                    :data-testid="`inspect-safety-btn-${lock.id}`"
                    @click="inspectSafety(lock)"
                  >
                    核验当前样本与配额
                  </button>
                  <div
                    v-if="inspectedTraffic[lock.id]"
                    class="cp-field-help cp-num"
                    style="margin-top: 6px"
                    :data-testid="`safety-result-${lock.id}`"
                  >
                    <span :class="COMPLETENESS_META[inspectedTraffic[lock.id]!.completeness].badgeClass">
                      {{ COMPLETENESS_META[inspectedTraffic[lock.id]!.completeness].label }}
                    </span>
                    <span v-if="inspectedTraffic[lock.id]!.stale" class="cp-badge cp-badge-warning" style="margin-left: 4px">
                      数据已过期 (&gt;15m)
                    </span>
                    <div style="margin-top: 4px">
                      当前用量：{{ formatBytesBinary(inspectedTraffic[lock.id]!.total_bytes) }}
                      / 配额：{{ formatBytesBinary(inspectedTraffic[lock.id]!.quota_bytes) }}
                      ({{ formatBpsPercent(inspectedTraffic[lock.id]!.utilization_basis_points) }})
                    </div>
                  </div>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <DisabledActionHint
                      :id="`release-breaker-${lock.id}`"
                      :disabled="getReleaseDisabledReason(lock).disabled || mutating"
                      :reason-code="getReleaseDisabledReason(lock).reasonCode"
                      :reason="getReleaseDisabledReason(lock).reason"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-warning cp-btn-sm"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          :data-testid="`release-breaker-btn-${lock.id}`"
                          @click="openConfirmAction('release', lock)"
                        >
                          安全解锁 / 重置
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      :id="`controlled-start-${lock.id}`"
                      :disabled="getControlledStartDisabledReason(lock).disabled || mutating"
                      :reason-code="getControlledStartDisabledReason(lock).reasonCode"
                      :reason="getControlledStartDisabledReason(lock).reason"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-primary cp-btn-sm"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          :data-testid="`controlled-start-btn-${lock.id}`"
                          @click="openConfirmAction('controlled_start', lock)"
                        >
                          跨月受控单次开机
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
        <div v-for="lock in filteredLocks" :key="lock.id" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong>{{ instanceMap.get(lock.instance_id)?.alias || lock.instance_id }}</strong>
            <span :class="BREAKER_STATUS_META[lock.status].badgeClass">
              {{ BREAKER_STATUS_META[lock.status].icon }} {{ BREAKER_STATUS_META[lock.status].label }}
            </span>
          </div>
          <div class="cp-field-help">{{ lock.period }} · {{ lock.reason }}</div>
          <div class="cp-mobile-card-row cp-num">
            <span>证据用量 / 阈值</span>
            <span>{{ formatBytesBinary(lock.evidence_used_bytes) }} / {{ formatBytesBinary(lock.evidence_threshold_bytes) }}</span>
          </div>
          <div class="cp-row-actions">
            <DisabledActionHint
              :id="`m-release-breaker-${lock.id}`"
              :disabled="getReleaseDisabledReason(lock).disabled || mutating"
              :reason-code="getReleaseDisabledReason(lock).reasonCode"
              :reason="getReleaseDisabledReason(lock).reason"
            >
              <template #default="{ describedBy, title, disabled }">
                <button
                  type="button"
                  class="cp-btn cp-btn-warning cp-btn-sm"
                  :disabled="disabled"
                  :aria-describedby="describedBy"
                  :title="title"
                  @click="openConfirmAction('release', lock)"
                >
                  安全解锁
                </button>
              </template>
            </DisabledActionHint>
            <DisabledActionHint
              :id="`m-controlled-start-${lock.id}`"
              :disabled="getControlledStartDisabledReason(lock).disabled || mutating"
              :reason-code="getControlledStartDisabledReason(lock).reasonCode"
              :reason="getControlledStartDisabledReason(lock).reason"
            >
              <template #default="{ describedBy, title, disabled }">
                <button
                  type="button"
                  class="cp-btn cp-btn-primary cp-btn-sm"
                  :disabled="disabled"
                  :aria-describedby="describedBy"
                  :title="title"
                  @click="openConfirmAction('controlled_start', lock)"
                >
                  跨月受控开机
                </button>
              </template>
            </DisabledActionHint>
          </div>
        </div>
      </div>
    </template>

    <ConfirmDangerModal
      :open="pendingAction !== null"
      mode="high_risk"
      :title="
        pendingAction?.kind === 'release'
          ? '确认安全解锁流量熔断锁（需重认证与确认令牌）'
          : '确认签发跨月受控单次开机许可（15 分钟监控）'
      "
      :resource-name="
        pendingAction?.instance?.alias || pendingAction?.lock.instance_id || ''
      "
      :resource-arn="pendingAction?.instance?.cloud_arn"
      :generation="pendingAction?.instance?.generation"
      :impact-summary="
        pendingAction?.kind === 'release'
          ? `将尝试释放熔断锁 ${pendingAction.lock.id}。后端将核验：是否存在新 UTC 账期完整有效样本，或是否已授权调高阈值并刷新确认；不会绕过手动停机锁或维护锁。`
          : `将签发单次受监控开机许可。开机后 15 分钟内若仍未取得完整新账期有效样本，系统将自动重新停机并产生告警。`
      "
      :billing-notice="
        pendingAction?.kind === 'controlled_start'
          ? '受控开机恢复运行后将继续按实例套餐计费，且在观察期内仍受流量与超额保护约束。'
          : '解锁后实例恢复允许开机，若用量仍超限将按最新策略重新触发熔断。'
      "
      :loading="mutating"
      @close="pendingAction = null"
      @request-reauth="ensureTrafficReauth('高危操作 5 分钟安全重认证')"
      @confirm="executeConfirmedAction"
    />
  </section>
</template>
