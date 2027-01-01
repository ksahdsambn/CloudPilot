<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import { announceStatus, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import TrafficSubnav from '../components/TrafficSubnav.vue'
import { acquireTrafficConfirmationToken, ensureTrafficReauth, trafficApi } from '../api'
import {
  COMPLETENESS_META,
  LEDGER_EVENT_META,
  formatBytesDecimal,
  formatBytesDual,
  formatUtcDateTime,
  getRegionalAllowanceInfo,
} from '../helpers'
import '../traffic.css'

const route = useRoute()
const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)
const poolId = computed(() => String(route.params.id ?? ''))

const loading = ref(true)
const mutatingGrant = ref(false)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const actionFeedback = ref<string | null>(null)

const pool = ref<ApiSchemas['SharedTrafficPool'] | null>(null)
const ledgerEvents = ref<ApiSchemas['SharedPoolLedgerEvent'][]>([])
const allInstances = ref<ApiSchemas['InstanceSummary'][]>([])
const rules = ref<ApiSchemas['TrafficRule'][]>([])

const pendingGrantAction = ref<{
  instance: ApiSchemas['InstanceSummary']
  grant: boolean
} | null>(null)

const poolRule = computed(
  () =>
    rules.value.find(
      (r) => r.scope_type === 'shared_pool' && r.scope_id === poolId.value,
    ) ?? null,
)

const authorizedInstanceIds = computed<Set<string>>(() => {
  return new Set(poolRule.value?.authorized_instance_ids ?? [])
})

const memberInstances = computed(() => {
  if (!pool.value) return []
  const p = pool.value
  const sameScope = allInstances.value.filter(
    (inst) => inst.account_id === p.account_id && inst.region === p.region,
  )
  const eqNormalized = p.bundle_equivalence_group.replace('_ipv6', '')
  const matchedEq = sameScope.filter((inst) =>
    inst.bundle_id.replace('_ipv6', '') === eqNormalized,
  )
  return matchedEq.length > 0 ? matchedEq : sameScope
})

const regionalInfo = computed(() =>
  pool.value ? getRegionalAllowanceInfo(pool.value.region) : null,
)

function isInstanceGranted(inst: ApiSchemas['InstanceSummary']): boolean {
  if (poolRule.value) {
    return authorizedInstanceIds.value.has(inst.id)
  }
  return inst.auto_destroy_authorized
}

async function loadPoolDetail() {
  if (!isAdmin.value || !poolId.value) {
    loading.value = false
    return
  }
  loading.value = true
  localError.value = null
  try {
    const [poolRes, ledgerRes, instRes, rulesRes] = await Promise.all([
      trafficApi.getSharedPool(poolId.value),
      trafficApi.getSharedPoolLedger(poolId.value, {
        limit: 100,
        sort_by: 'occurred_at',
        sort_dir: 'desc',
      }),
      trafficApi.listInstances({ limit: 200 }),
      trafficApi.listTrafficRules({ limit: 100 }),
    ])
    pool.value = poolRes
    ledgerEvents.value = ledgerRes.items
    allInstances.value = instRes.items
    rules.value = rulesRes.items
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

function openGrantModal(instance: ApiSchemas['InstanceSummary'], grant: boolean) {
  if (!isAdmin.value) return
  pendingGrantAction.value = { instance, grant }
}

async function confirmGrantChange() {
  const act = pendingGrantAction.value
  if (!act || !pool.value || mutatingGrant.value) return
  mutatingGrant.value = true
  localError.value = null
  actionFeedback.value = null
  try {
    const nextIds = new Set(authorizedInstanceIds.value)
    if (act.grant) {
      nextIds.add(act.instance.id)
    } else {
      nextIds.delete(act.instance.id)
    }

    const existing = poolRule.value
    const payload: ApiSchemas['CreateTrafficRuleRequest'] = {
      scope_type: 'shared_pool',
      scope_id: pool.value.id,
      enabled: existing?.enabled ?? true,
      tiers:
        existing?.tiers && existing.tiers.length > 0
          ? existing.tiers
          : [
              {
                tier_order: 1,
                threshold_kind: 'percent_bps',
                threshold_value: 9000,
                reserve_bytes: 0,
                action_mode: 'notify_only',
                delay_after_stop_minutes: null,
              },
            ],
      auto_destroy_enabled: existing?.auto_destroy_enabled ?? act.grant,
      countdown_minutes: existing?.countdown_minutes ?? 30,
      max_affected_instances: existing?.max_affected_instances ?? 1,
      selection_order: existing?.selection_order ?? 'highest_usage',
      excluded_instance_ids: existing?.excluded_instance_ids ?? [],
      accelerate_collection: existing?.accelerate_collection ?? false,
      block_create_on_exceed: existing?.block_create_on_exceed ?? false,
      authorized_instance_ids: Array.from(nextIds),
      action_mode: existing?.action_mode ?? 'notify_only',
    }

    const token = await acquireTrafficConfirmationToken({
      action: existing ? 'traffic_rule.update' : 'traffic_rule.create',
      actionLabel: act.grant
        ? `授权共享池实例 ${act.instance.alias} 自动销毁资格`
        : `撤销共享池实例 ${act.instance.alias} 自动销毁资格`,
      resources: [],
      params: existing ? { id: existing.id, body: payload } : payload,
    })

    if (!token) {
      mutatingGrant.value = false
      return
    }

    if (existing) {
      await trafficApi.updateTrafficRule(existing.id, payload, token)
    } else {
      await trafficApi.createTrafficRule(payload, token)
    }

    actionFeedback.value = act.grant
      ? `已授予实例 ${act.instance.alias} (gen=${act.instance.generation}) 共享池自动销毁资格`
      : `已撤销实例 ${act.instance.alias} 的共享池自动销毁资格`
    pendingGrantAction.value = null
    announceStatus(actionFeedback.value, 'polite')
    await loadPoolDetail()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    mutatingGrant.value = false
  }
}

onMounted(() => {
  void loadPoolDetail()
})
</script>

<template>
  <section class="cp-traffic-page" aria-labelledby="pool-detail-heading">
    <div class="cp-traffic-header">
      <div class="cp-traffic-title-group">
        <span class="cp-badge cp-badge-primary">NET-02 / NET-03 共享流量池账本详情</span>
        <h1 id="pool-detail-heading">
          {{ pool ? `${pool.account_alias || pool.account_id} · ${pool.region} · ${pool.bundle_equivalence_group}` : '共享流量池账本详情' }}
        </h1>
        <p class="cp-traffic-subtitle">
          查看成员实例拆分、区域半额/全额口径、逐实例自动销毁授权（TrafficPoolAutoDestroyGrant）及历史账本事件流。
        </p>
      </div>
      <div class="cp-traffic-actions">
        <DataFreshnessBadge :updated-at="updatedAt" />
        <RouterLink to="/traffic/pools" class="cp-btn cp-btn-sm">返回共享池列表</RouterLink>
      </div>
    </div>

    <TrafficSubnav />

    <div
      v-if="!isAdmin"
      class="cp-notice-box cp-notice-danger"
      role="alert"
      data-testid="pool-detail-forbidden"
    >
      仅超级管理员（super_admin）可查看共享流量池账本与管理自动销毁授权。
    </div>

    <template v-else>
      <ErrorBanner :error="localError" allow-retry @retry="loadPoolDetail" @dismiss="localError = null" />

      <div
        v-if="actionFeedback"
        class="cp-notice-box cp-notice-success"
        role="status"
        aria-live="polite"
        data-testid="pool-grant-feedback"
      >
        {{ actionFeedback }}
      </div>

      <div v-if="loading" class="cp-card">
        <div class="cp-skeleton-line" style="width: 80%; margin-bottom: 8px" />
        <div class="cp-skeleton-line" style="width: 60%" />
      </div>

      <template v-else-if="pool">
        <!-- Regional Half-Allowance vs Full-Allowance Indicator -->
        <div
          v-if="regionalInfo"
          class="cp-notice-box"
          :class="regionalInfo.isHalf ? 'cp-notice-warning' : 'cp-notice-primary'"
          data-testid="regional-allowance-indicator"
        >
          <span :class="regionalInfo.badgeClass" style="margin-right: 8px">
            {{ regionalInfo.badgeLabel }}
          </span>
          <span>{{ regionalInfo.explanation }}</span>
        </div>

        <div
          v-if="(pool.pending_verification_bytes ?? 0) > 0 || pool.completeness !== 'complete'"
          class="cp-notice-box cp-notice-warning"
          data-testid="pool-completeness-warning"
        >
          <strong>待核验 / 估算警告：</strong>
          当前池完整度为 <code>{{ pool.completeness }}</code>，
          待核验桶流量：{{ formatBytesDual(pool.pending_verification_bytes ?? 0) }}。
          无法拆分或未核验的历史额度变化不得触发自动销毁，也不能用新增实例冲销已产生超额费用。
        </div>

        <!-- Pool Quota Summary -->
        <div class="cp-grid-4">
          <div class="cp-card cp-metric-card">
            <span class="cp-metric-label">并存总配额</span>
            <strong class="cp-metric-value">{{ formatBytesDecimal(pool.total_allowance_bytes) }}</strong>
            <span class="cp-metric-meta">{{ formatBytesDual(pool.total_allowance_bytes) }}</span>
          </div>
          <div class="cp-card cp-metric-card">
            <span class="cp-metric-label">当期已用总量</span>
            <strong class="cp-metric-value">{{ formatBytesDecimal(pool.used_bytes) }}</strong>
            <span class="cp-metric-meta">账期：{{ pool.period }}</span>
          </div>
          <div class="cp-card cp-metric-card">
            <span class="cp-metric-label">剩余共享额度</span>
            <strong class="cp-metric-value">{{ formatBytesDecimal(pool.remaining_bytes) }}</strong>
            <span class="cp-metric-meta">{{ pool.calculation_basis || '按并发槽位与账期累计' }}</span>
          </div>
          <div class="cp-card cp-metric-card">
            <span class="cp-metric-label">账本完整度</span>
            <strong class="cp-metric-value">{{ COMPLETENESS_META[pool.completeness].label }}</strong>
            <span class="cp-metric-meta">待核验：{{ formatBytesDecimal(pool.pending_verification_bytes ?? 0) }}</span>
          </div>
        </div>

        <!-- Member Instances & TrafficPoolAutoDestroyGrant Management -->
        <div class="cp-card" data-testid="pool-members-card">
          <div class="cp-traffic-header">
            <div>
              <h2 style="margin: 0; font-size: 16px">成员实例与自动销毁逐台授权 (TrafficPoolAutoDestroyGrant)</h2>
              <p class="cp-field-help">
                共享流量池自动销毁默认关闭；必须由超级管理员逐台显式授权、完成 5 分钟重认证与确认令牌，且仅对未开启销毁保护锁的实例生效。
              </p>
            </div>
            <span class="cp-badge">
              {{ poolRule ? `已关联共享池规则 ${poolRule.id}` : '尚未创建共享池规则（授权时自动初始化）' }}
            </span>
          </div>

          <div v-if="memberInstances.length === 0" class="cp-empty-state">
            当前账号与区域下暂无活跃成员实例（历史删除实例的用量仍保留在下方账本中）。
          </div>
          <template v-else>
            <div class="cp-table-wrap" style="margin-top: 12px">
              <table class="cp-table">
                <thead>
                  <tr>
                    <th>实例别名 / 代次</th>
                    <th>套餐 / 状态</th>
                    <th>单机已用 / 配额</th>
                    <th>保护锁 & 池自动销毁授权</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="inst in memberInstances" :key="inst.id" :data-testid="`pool-member-row-${inst.id}`">
                    <td>
                      <strong>{{ inst.alias }}</strong>
                      <div class="cp-field-help">
                        <code>{{ inst.cloud_name }}</code> · gen={{ inst.generation }}
                      </div>
                    </td>
                    <td>
                      <code>{{ inst.bundle_id }}</code>
                      <div class="cp-field-help">{{ inst.state }}</div>
                    </td>
                    <td>
                      {{ formatBytesDecimal(inst.traffic_used_bytes) }} / {{ formatBytesDecimal(inst.traffic_quota_bytes) }}
                    </td>
                    <td>
                      <div class="cp-row-actions">
                        <span :class="inst.protection_locked ? 'cp-badge cp-badge-success' : 'cp-badge cp-badge-warning'">
                          {{ inst.protection_locked ? '🛡 销毁保护已开启' : '⚠ 销毁保护已解除' }}
                        </span>
                        <span
                          :class="isInstanceGranted(inst) ? 'cp-badge cp-badge-danger' : 'cp-badge'"
                          :data-testid="`grant-status-${inst.id}`"
                        >
                          {{ isInstanceGranted(inst) ? '已授权共享池自动销毁' : '未授权（默认关闭）' }}
                        </span>
                      </div>
                    </td>
                    <td>
                      <div class="cp-row-actions">
                        <DisabledActionHint
                          :id="`grant-pool-${inst.id}`"
                          :disabled="!isAdmin || mutatingGrant"
                          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                        >
                          <template #default="{ describedBy, title, disabled }">
                            <button
                              v-if="!isInstanceGranted(inst)"
                              type="button"
                              class="cp-btn cp-btn-danger cp-btn-sm"
                              :disabled="disabled"
                              :aria-describedby="describedBy"
                              :title="title"
                              :data-testid="`grant-autodestroy-btn-${inst.id}`"
                              @click="openGrantModal(inst, true)"
                            >
                              授权自动销毁
                            </button>
                            <button
                              v-else
                              type="button"
                              class="cp-btn cp-btn-sm"
                              :disabled="disabled"
                              :aria-describedby="describedBy"
                              :title="title"
                              :data-testid="`revoke-autodestroy-btn-${inst.id}`"
                              @click="openGrantModal(inst, false)"
                            >
                              撤销授权
                            </button>
                          </template>
                        </DisabledActionHint>
                      </div>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <div class="cp-mobile-cards" style="margin-top: 12px">
              <div v-for="inst in memberInstances" :key="inst.id" class="cp-mobile-card">
                <div class="cp-mobile-card-row">
                  <strong>{{ inst.alias }} (gen={{ inst.generation }})</strong>
                  <span :class="isInstanceGranted(inst) ? 'cp-badge cp-badge-danger' : 'cp-badge'">
                    {{ isInstanceGranted(inst) ? '已授权自动销毁' : '未授权' }}
                  </span>
                </div>
                <div class="cp-mobile-card-row">
                  <span>套餐 / 用量</span>
                  <span>{{ inst.bundle_id }} · {{ formatBytesDecimal(inst.traffic_used_bytes) }}</span>
                </div>
                <div class="cp-row-actions">
                  <button
                    v-if="!isInstanceGranted(inst)"
                    type="button"
                    class="cp-btn cp-btn-danger cp-btn-sm"
                    :disabled="mutatingGrant"
                    @click="openGrantModal(inst, true)"
                  >
                    授权自动销毁
                  </button>
                  <button
                    v-else
                    type="button"
                    class="cp-btn cp-btn-sm"
                    :disabled="mutatingGrant"
                    @click="openGrantModal(inst, false)"
                  >
                    撤销授权
                  </button>
                </div>
              </div>
            </div>
          </template>
        </div>

        <!-- Historical Ledger Events -->
        <div class="cp-card" data-testid="pool-ledger-events-card">
          <h2 style="margin: 0 0 12px; font-size: 16px">历史共享池账本事件流（防删机清零）</h2>
          <div v-if="ledgerEvents.length === 0" class="cp-empty-state">暂无账本变动事件</div>
          <template v-else>
            <div class="cp-table-wrap">
              <table class="cp-table">
                <thead>
                  <tr>
                    <th>发生时间 (UTC)</th>
                    <th>事件类型</th>
                    <th>实例 ID</th>
                    <th>额度变化</th>
                    <th>已用变化</th>
                    <th>说明</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="ev in ledgerEvents" :key="ev.id">
                    <td>{{ formatUtcDateTime(ev.occurred_at) }}</td>
                    <td>
                      <span :class="LEDGER_EVENT_META[ev.event_type].badgeClass">
                        {{ LEDGER_EVENT_META[ev.event_type].label }}
                      </span>
                    </td>
                    <td><code>{{ ev.instance_id || '—' }}</code></td>
                    <td>{{ formatBytesDecimal(ev.delta_allowance_bytes) }}</td>
                    <td>{{ formatBytesDecimal(ev.delta_used_bytes) }}</td>
                    <td>{{ ev.note || '—' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>

            <div class="cp-mobile-cards">
              <div v-for="ev in ledgerEvents" :key="ev.id" class="cp-mobile-card">
                <div class="cp-mobile-card-row">
                  <span :class="LEDGER_EVENT_META[ev.event_type].badgeClass">
                    {{ LEDGER_EVENT_META[ev.event_type].label }}
                  </span>
                  <span>{{ formatUtcDateTime(ev.occurred_at) }}</span>
                </div>
                <div class="cp-mobile-card-row">
                  <span>额度变化 / 已用变化</span>
                  <span>{{ formatBytesDecimal(ev.delta_allowance_bytes) }} / {{ formatBytesDecimal(ev.delta_used_bytes) }}</span>
                </div>
                <div v-if="ev.note" class="cp-field-help">{{ ev.note }}</div>
              </div>
            </div>
          </template>
        </div>
      </template>
    </template>

    <ConfirmDangerModal
      :open="pendingGrantAction !== null"
      mode="high_risk"
      :title="
        pendingGrantAction?.grant
          ? '确认授权共享池自动销毁资格（高危操作）'
          : '确认撤销共享池自动销毁授权'
      "
      :resource-name="pendingGrantAction?.instance.alias ?? ''"
      :resource-arn="pendingGrantAction?.instance.cloud_arn"
      :generation="pendingGrantAction?.instance.generation"
      :impact-summary="
        pendingGrantAction?.grant
          ? '授权后，当所属共享流量池触发自动销毁阈值且本实例未开启保护锁时，系统可对该实例发起倒计时并执行 DeleteInstance。'
          : '撤销后，本实例将不再被共享流量池自动销毁规则选中。'
      "
      :billing-notice="
        pendingGrantAction?.grant
          ? '自动销毁仍需先完成连续 3 个完整采样确认、发送有效预告回执并经过可取消倒计时；此前已产生的超额费用不会免除。'
          : undefined
      "
      :require-confirm-text="Boolean(pendingGrantAction?.grant)"
      :expected-confirm-text="pendingGrantAction?.instance.alias"
      :loading="mutatingGrant"
      @close="pendingGrantAction = null"
      @request-reauth="ensureTrafficReauth('高危操作 5 分钟安全重认证')"
      @confirm="confirmGrantChange"
    />
  </section>
</template>
