<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { announceStatus, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import TrafficSubnav from '../components/TrafficSubnav.vue'
import { acquireTrafficConfirmationToken, ensureTrafficReauth, trafficApi } from '../api'
import {
  ACTION_MODE_META,
  formatBpsPercent,
  formatBytesBinary,
  hasStopThenHigherDestroyTrap,
  unitToBytes,
  validateTiersAscending,
  type TrafficActionMode,
  type TrafficThresholdTier,
  type TrafficUnit,
} from '../helpers'
import '../traffic.css'

interface EditableTier {
  threshold_kind: 'percent_bps' | 'absolute_bytes'
  percent_input: number
  abs_amount: number
  abs_unit: TrafficUnit
  reserve_bytes: number
  action_mode: TrafficActionMode
  delay_after_stop_minutes: number | null
}

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)
const isReadonly = computed(() => auth.isReadonly.value)

const loading = ref(true)
const saving = ref(false)
const deletingId = ref<string | null>(null)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const validationErrors = ref<string[]>([])
const actionFeedback = ref<string | null>(null)

const rules = ref<ApiSchemas['TrafficRule'][]>([])
const instances = ref<ApiSchemas['InstanceSummary'][]>([])
const pools = ref<ApiSchemas['SharedTrafficPool'][]>([])
const users = ref<ApiSchemas['UserProfile'][]>([])
const channels = ref<ApiSchemas['NotificationChannel'][]>([])
const scopeFilter = ref<'all' | 'instance' | 'user' | 'shared_pool'>('all')

const editingRuleId = ref<string | null>(null)
const dangerModalOpen = ref(false)

const form = reactive<{
  scope_type: 'instance' | 'user' | 'shared_pool'
  scope_id: string
  enabled: boolean
  auto_destroy_enabled: boolean
  countdown_minutes: number
  accelerate_collection: boolean
  block_create_on_exceed: boolean
  max_affected_instances: number | null
  selection_order: 'highest_usage' | 'lowest_usage' | 'newest_first' | 'oldest_first' | null
  excluded_instance_ids: string[]
  authorized_instance_ids: string[]
  tiers: EditableTier[]
}>({
  scope_type: 'instance',
  scope_id: '',
  enabled: true,
  auto_destroy_enabled: false,
  countdown_minutes: 30,
  accelerate_collection: false,
  block_create_on_exceed: false,
  max_affected_instances: null,
  selection_order: 'highest_usage',
  excluded_instance_ids: [],
  authorized_instance_ids: [],
  tiers: [
    {
      threshold_kind: 'percent_bps',
      percent_input: 70,
      abs_amount: 500,
      abs_unit: 'GiB',
      reserve_bytes: 0,
      action_mode: 'notify_only',
      delay_after_stop_minutes: null,
    },
    {
      threshold_kind: 'percent_bps',
      percent_input: 85,
      abs_amount: 800,
      abs_unit: 'GiB',
      reserve_bytes: 0,
      action_mode: 'notify_only',
      delay_after_stop_minutes: null,
    },
  ],
})

const hasEmergencyChannel = computed(() =>
  channels.value.some((c) => c.enabled),
)

const filteredRules = computed(() => {
  if (scopeFilter.value === 'all') return rules.value
  return rules.value.filter((r) => r.scope_type === scopeFilter.value)
})

const builtTiers = computed<TrafficThresholdTier[]>(() =>
  form.tiers.map((t, index) => {
    const thresholdValue =
      t.threshold_kind === 'percent_bps'
        ? Math.round(t.percent_input * 100)
        : (unitToBytes(t.abs_amount, t.abs_unit) ?? 0)
    return {
      tier_order: index + 1,
      threshold_kind: t.threshold_kind,
      threshold_value: thresholdValue,
      reserve_bytes: Math.max(0, Math.trunc(t.reserve_bytes || 0)),
      action_mode: t.action_mode,
      delay_after_stop_minutes:
        t.action_mode === 'stop_then_delay_destroy'
          ? (t.delay_after_stop_minutes ?? 60)
          : null,
    }
  }),
)

const hasTrapWarning = computed(() => hasStopThenHigherDestroyTrap(builtTiers.value))

const requiresDestroyConfirmation = computed(
  () =>
    form.auto_destroy_enabled ||
    builtTiers.value.some((t) => ACTION_MODE_META[t.action_mode].isDestroy),
)

const scopeTargetOptions = computed(() => {
  if (form.scope_type === 'instance') {
    return instances.value.map((i) => ({
      id: i.id,
      label: `${i.alias} (${i.cloud_name} · ${i.region})`,
    }))
  }
  if (form.scope_type === 'shared_pool') {
    return pools.value.map((p) => ({
      id: p.id,
      label: `${p.account_alias || p.account_id} · ${p.region} · ${p.bundle_equivalence_group} (${p.period})`,
    }))
  }
  if (isAdmin.value && users.value.length > 0) {
    return users.value.map((u) => ({
      id: u.id,
      label: `${u.display_name || u.username} (${u.role})`,
    }))
  }
  const meId = auth.state.user?.id
  return meId
    ? [{ id: meId, label: `${auth.state.user?.display_name || auth.state.user?.username} (本人)` }]
    : []
})

function resolveScopeLabel(scopeType: ApiSchemas['TrafficRule']['scope_type'], scopeId: string): string {
  if (scopeType === 'instance') {
    const inst = instances.value.find((i) => i.id === scopeId)
    return inst ? `${inst.alias} (${inst.region})` : scopeId
  }
  if (scopeType === 'shared_pool') {
    const pool = pools.value.find((p) => p.id === scopeId)
    return pool ? `${pool.account_alias || pool.account_id} · ${pool.region}` : scopeId
  }
  const user = users.value.find((u) => u.id === scopeId)
  return user ? `${user.display_name || user.username}` : scopeId
}

function formatScopeTypeName(scopeType: ApiSchemas['TrafficRule']['scope_type']): string {
  if (scopeType === 'instance') return '单实例'
  if (scopeType === 'user') return '用户配额'
  return '共享流量池'
}

function formatTierCondition(tier: TrafficThresholdTier): string {
  const val =
    tier.threshold_kind === 'percent_bps'
      ? formatBpsPercent(tier.threshold_value)
      : formatBytesBinary(tier.threshold_value)
  const reserve =
    tier.reserve_bytes > 0 ? ` (预留 ${formatBytesBinary(tier.reserve_bytes)})` : ''
  return `${val}${reserve}`
}

function formatTierAction(tier: TrafficThresholdTier): string {
  const mode = ACTION_MODE_META[tier.action_mode].label
  const delay =
    tier.action_mode === 'stop_then_delay_destroy' && tier.delay_after_stop_minutes
      ? ` (停机后等 ${tier.delay_after_stop_minutes} 分钟)`
      : ''
  return `${mode}${delay}`
}

function primaryActionMode(tiers: TrafficThresholdTier[]): TrafficActionMode {
  for (const mode of [
    'snapshot_then_destroy',
    'stop_then_delay_destroy',
    'destroy_notify',
    'stop',
    'notify_only',
  ] as TrafficActionMode[]) {
    if (tiers.some((t) => t.action_mode === mode)) return mode
  }
  return 'notify_only'
}

function applyBuiltinTemplate() {
  form.tiers = [
    {
      threshold_kind: 'percent_bps',
      percent_input: 70,
      abs_amount: 700,
      abs_unit: 'GiB',
      reserve_bytes: 0,
      action_mode: 'notify_only',
      delay_after_stop_minutes: null,
    },
    {
      threshold_kind: 'percent_bps',
      percent_input: 85,
      abs_amount: 850,
      abs_unit: 'GiB',
      reserve_bytes: 0,
      action_mode: 'notify_only',
      delay_after_stop_minutes: null,
    },
    {
      threshold_kind: 'percent_bps',
      percent_input: 90,
      abs_amount: 900,
      abs_unit: 'GiB',
      reserve_bytes: 0,
      action_mode: 'notify_only',
      delay_after_stop_minutes: null,
    },
    {
      threshold_kind: 'percent_bps',
      percent_input: 95,
      abs_amount: 950,
      abs_unit: 'GiB',
      reserve_bytes: 0,
      action_mode: 'stop',
      delay_after_stop_minutes: null,
    },
  ]
  validationErrors.value = []
}

function addTier() {
  const last = form.tiers[form.tiers.length - 1]
  form.tiers.push({
    threshold_kind: last?.threshold_kind ?? 'percent_bps',
    percent_input: Math.min(100, (last?.percent_input ?? 70) + 5),
    abs_amount: (last?.abs_amount ?? 500) + 100,
    abs_unit: last?.abs_unit ?? 'GiB',
    reserve_bytes: 0,
    action_mode: 'notify_only',
    delay_after_stop_minutes: null,
  })
}

function removeTier(index: number) {
  if (form.tiers.length <= 1) return
  form.tiers.splice(index, 1)
}

function resetForm() {
  editingRuleId.value = null
  form.scope_type = 'instance'
  form.scope_id = instances.value[0]?.id ?? ''
  form.enabled = true
  form.auto_destroy_enabled = false
  form.countdown_minutes = 30
  form.accelerate_collection = false
  form.block_create_on_exceed = false
  form.max_affected_instances = null
  form.selection_order = 'highest_usage'
  form.excluded_instance_ids = []
  form.authorized_instance_ids = []
  validationErrors.value = []
}

function startEditRule(rule: ApiSchemas['TrafficRule']) {
  editingRuleId.value = rule.id
  form.scope_type = rule.scope_type
  form.scope_id = rule.scope_id
  form.enabled = rule.enabled
  form.auto_destroy_enabled = rule.auto_destroy_enabled
  form.countdown_minutes = rule.countdown_minutes
  form.accelerate_collection = rule.accelerate_collection
  form.block_create_on_exceed = rule.block_create_on_exceed
  form.max_affected_instances = rule.max_affected_instances ?? null
  form.selection_order = rule.selection_order ?? 'highest_usage'
  form.excluded_instance_ids = [...(rule.excluded_instance_ids ?? [])]
  form.authorized_instance_ids = [...(rule.authorized_instance_ids ?? [])]
  form.tiers = rule.tiers.map((t) => ({
    threshold_kind: t.threshold_kind,
    percent_input: t.threshold_kind === 'percent_bps' ? t.threshold_value / 100 : 80,
    abs_amount:
      t.threshold_kind === 'absolute_bytes'
        ? Number((t.threshold_value / 1024 ** 3).toFixed(3))
        : 500,
    abs_unit: 'GiB',
    reserve_bytes: t.reserve_bytes,
    action_mode: t.action_mode,
    delay_after_stop_minutes: t.delay_after_stop_minutes ?? null,
  }))
  validationErrors.value = []
}

function toggleArrayId(list: string[], id: string) {
  const idx = list.indexOf(id)
  if (idx >= 0) list.splice(idx, 1)
  else list.push(id)
}

async function loadData() {
  loading.value = true
  localError.value = null
  try {
    const [ruleRes, instRes, chanRes] = await Promise.all([
      trafficApi.listTrafficRules({ limit: 100 }),
      trafficApi.listInstances({ limit: 100 }),
      trafficApi.listNotificationChannels({ limit: 50 }),
    ])
    rules.value = ruleRes.items
    instances.value = instRes.items
    channels.value = chanRes.items

    if (isAdmin.value) {
      const [poolRes, userRes] = await Promise.all([
        trafficApi.listSharedPools({ limit: 50 }),
        trafficApi.listUsers({ limit: 100 }),
      ])
      pools.value = poolRes.items
      users.value = userRes.items
    }

    if (!form.scope_id && instRes.items.length > 0) {
      form.scope_id = instRes.items[0]!.id
    }
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

function buildPayload(): ApiSchemas['CreateTrafficRuleRequest'] {
  return {
    scope_type: form.scope_type,
    scope_id: form.scope_id.trim(),
    enabled: form.enabled,
    tiers: builtTiers.value,
    auto_destroy_enabled: form.auto_destroy_enabled,
    countdown_minutes: Math.max(1, Math.min(10080, Math.trunc(form.countdown_minutes || 30))),
    max_affected_instances:
      form.scope_type === 'instance' ? null : form.max_affected_instances,
    selection_order: form.scope_type === 'instance' ? null : form.selection_order,
    excluded_instance_ids:
      form.scope_type === 'instance' ? [] : [...form.excluded_instance_ids],
    accelerate_collection: form.accelerate_collection,
    block_create_on_exceed: form.block_create_on_exceed,
    authorized_instance_ids:
      form.scope_type === 'shared_pool' ? [...form.authorized_instance_ids] : undefined,
    action_mode: primaryActionMode(builtTiers.value),
  }
}

function handleSaveClick() {
  if (isReadonly.value) return
  validationErrors.value = []
  if (!form.scope_id.trim()) {
    validationErrors.value.push('请选择策略作用对象 (scope_id)')
  }
  if (form.scope_type === 'shared_pool' && !isAdmin.value) {
    validationErrors.value.push('普通用户无权配置共享流量池策略')
  }
  if (form.auto_destroy_enabled && !hasEmergencyChannel.value) {
    validationErrors.value.push('未检测到可用紧急通知渠道，禁止启用自动销毁规则')
  }
  validationErrors.value.push(...validateTiersAscending(builtTiers.value))
  if (validationErrors.value.length > 0) return

  if (requiresDestroyConfirmation.value) {
    dangerModalOpen.value = true
    return
  }
  void commitSave(false)
}

async function commitSave(withConfirmation: boolean) {
  saving.value = true
  localError.value = null
  actionFeedback.value = null
  try {
    const payload = buildPayload()
    let confirmationToken: string | undefined
    if (withConfirmation) {
      const token = await acquireTrafficConfirmationToken({
        action: editingRuleId.value ? 'traffic_rule.update' : 'traffic_rule.create',
        actionLabel: '启用自动销毁流量策略',
        resources: [],
        params: editingRuleId.value ? { id: editingRuleId.value, body: payload } : payload,
      })
      if (!token) {
        saving.value = false
        return
      }
      confirmationToken = token
    }

    if (editingRuleId.value) {
      await trafficApi.updateTrafficRule(editingRuleId.value, payload, confirmationToken)
      actionFeedback.value = `已更新流量策略 ${editingRuleId.value}`
    } else {
      const created = await trafficApi.createTrafficRule(payload, confirmationToken)
      actionFeedback.value = `已创建流量策略 ${created.id}`
    }
    dangerModalOpen.value = false
    announceStatus(actionFeedback.value, 'polite')
    await loadData()
    resetForm()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    saving.value = false
  }
}

async function handleDeleteRule(rule: ApiSchemas['TrafficRule']) {
  if (isReadonly.value || deletingId.value) return
  deletingId.value = rule.id
  localError.value = null
  actionFeedback.value = null
  try {
    await trafficApi.deleteTrafficRule(rule.id)
    actionFeedback.value = `已删除流量策略 ${rule.id}`
    announceStatus(actionFeedback.value, 'polite')
    if (editingRuleId.value === rule.id) resetForm()
    await loadData()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    deletingId.value = null
  }
}

onMounted(() => {
  void loadData()
})
</script>

<template>
  <section class="cp-page cp-traffic-page" aria-label="多级流量策略">
    <PageHeader
      title="多级流量策略"
      :count="!loading ? filteredRules.length : null"
      count-label="策略规则数量"
      subtitle="按「对象 → 条件 → 动作」配置实例、用户与共享池多级阈值；自动销毁须具备有效紧急通知渠道并完成高危确认。"
      :show-search-link="true"
      :show-bell-link="true"
    >
      <template #badge>
        <span class="cp-badge cp-badge-primary">NET-03 多级阈值保护</span>
        <DataFreshnessBadge :updated-at="updatedAt" />
      </template>
      <template #actions>
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          :disabled="loading"
          :aria-busy="loading"
          @click="loadData"
        >
          <CpIcon name="refresh" :size="15" />
          <span>刷新规则</span>
        </button>
      </template>
      <template #below>
        <TrafficSubnav />
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" allow-retry @retry="loadData" @dismiss="localError = null" />

    <div
      v-if="actionFeedback"
      class="cp-notice-box cp-notice-success"
      role="status"
      aria-live="polite"
      data-testid="rules-action-feedback"
    >
      {{ actionFeedback }}
    </div>

    <div
      v-if="!loading && !hasEmergencyChannel"
      class="cp-notice-box cp-notice-warning"
      role="alert"
      data-testid="missing-emergency-channel-alert"
    >
      <strong>未检测到可用的紧急通知渠道：</strong>
      为防止无人值守误删实例，系统已阻断启用自动销毁规则（<code>auto_destroy_enabled</code>）。
      <RouterLink to="/notifications/channels" class="cp-inline-link" data-testid="goto-channels-link">
        前往配置通知渠道 →
      </RouterLink>
    </div>

    <!-- Existing Rules List: Object -> Condition -> Action -->
    <div class="cp-card" data-testid="traffic-rules-list-card">
      <div class="cp-traffic-header">
        <div>
          <h2 style="margin: 0; font-size: 16px">已配置流量策略（对象 → 条件 → 动作）</h2>
          <p class="cp-field-help">从左到右阅读每条策略的作用对象、分级阈值条件与触发动作。</p>
        </div>
        <div class="cp-row-actions">
          <label for="rule-scope-filter" class="sr-only">按作用域筛选</label>
          <select
            id="rule-scope-filter"
            v-model="scopeFilter"
            class="cp-select"
            style="width: 175px"
            data-testid="rule-scope-filter"
          >
            <option value="all">全部作用域</option>
            <option value="instance">实例级 (instance)</option>
            <option value="user">用户级 (user)</option>
            <option value="shared_pool">共享池级 (shared_pool)</option>
          </select>
        </div>
      </div>

      <div v-if="loading" class="cp-form-stack" style="margin-top: 12px" aria-busy="true">
        <div v-for="idx in 2" :key="idx" class="cp-skeleton-row" />
      </div>
      <EmptyState
        v-else-if="filteredRules.length === 0"
        title="暂无匹配的流量策略规则"
        description="可使用下方编辑器创建多级阈值策略或一键应用内置保护模板。"
        icon="traffic"
        style="margin-top: 12px"
      />
      <template v-else>
        <div class="cp-rule-flow-list" style="margin-top: 12px">
          <article
            v-for="rule in filteredRules"
            :key="rule.id"
            class="cp-rule-flow-card"
            :data-testid="`rule-row-${rule.id}`"
          >
            <div class="cp-rule-flow-main" :data-testid="`rule-flow-${rule.id}`">
              <!-- Column 1: Object -->
              <div class="cp-rule-col">
                <span class="cp-rule-col-label">对象</span>
                <div class="cp-row-actions">
                  <span class="cp-badge cp-badge-primary">{{ formatScopeTypeName(rule.scope_type) }}</span>
                  <strong>{{ resolveScopeLabel(rule.scope_type, rule.scope_id) }}</strong>
                </div>
                <div class="cp-field-help cp-num">
                  <code>{{ rule.id }}</code> · v{{ rule.version }} ·
                  <span :class="rule.enabled ? 'cp-text-success' : 'cp-text-muted'">
                    {{ rule.enabled ? '已启用' : '已停用' }}
                  </span>
                </div>
              </div>

              <span class="cp-rule-arrow" aria-hidden="true">→</span>

              <!-- Column 2: Condition -->
              <div class="cp-rule-col">
                <span class="cp-rule-col-label">条件（升序阈值）</span>
                <div class="cp-form-stack" style="gap: 4px">
                  <div v-for="tier in rule.tiers" :key="tier.tier_order" class="cp-num">
                    <span class="cp-badge">T{{ tier.tier_order }}</span>
                    <strong style="margin-left: 6px">{{ formatTierCondition(tier) }}</strong>
                  </div>
                </div>
              </div>

              <span class="cp-rule-arrow" aria-hidden="true">→</span>

              <!-- Column 3: Action -->
              <div class="cp-rule-col">
                <span class="cp-rule-col-label">动作与防护</span>
                <div class="cp-form-stack" style="gap: 4px">
                  <div v-for="tier in rule.tiers" :key="tier.tier_order" class="cp-row-actions">
                    <span :class="ACTION_MODE_META[tier.action_mode].badgeClass">
                      {{ ACTION_MODE_META[tier.action_mode].icon }} {{ formatTierAction(tier) }}
                    </span>
                  </div>
                </div>
                <div class="cp-row-actions" style="margin-top: 6px">
                  <span :class="rule.auto_destroy_enabled ? 'cp-badge cp-badge-danger' : 'cp-badge'">
                    {{ rule.auto_destroy_enabled ? `自动销毁 (${rule.countdown_minutes}m)` : '自动销毁关闭' }}
                  </span>
                  <span v-if="rule.accelerate_collection" class="cp-badge">加速采集</span>
                  <span v-if="rule.block_create_on_exceed" class="cp-badge">超限禁建</span>
                </div>
              </div>
            </div>

            <div class="cp-rule-flow-actions">
              <DisabledActionHint
                :id="`edit-rule-${rule.id}`"
                :disabled="isReadonly || (rule.scope_type === 'shared_pool' && !isAdmin)"
                :reason-code="isReadonly ? 'READONLY_OR_INSUFFICIENT_SCOPE' : undefined"
                :reason="
                  !isReadonly && rule.scope_type === 'shared_pool' && !isAdmin
                    ? '共享流量池规则仅超级管理员可修改'
                    : undefined
                "
              >
                <template #default="{ describedBy, title, disabled }">
                  <button
                    type="button"
                    class="cp-btn cp-btn-sm"
                    :disabled="disabled"
                    :aria-describedby="describedBy"
                    :title="title"
                    :data-testid="`edit-rule-btn-${rule.id}`"
                    @click="startEditRule(rule)"
                  >
                    <CpIcon name="edit" :size="14" />
                    <span>编辑</span>
                  </button>
                </template>
              </DisabledActionHint>

              <DisabledActionHint
                :id="`del-rule-${rule.id}`"
                :disabled="isReadonly || (rule.scope_type === 'shared_pool' && !isAdmin)"
                :reason-code="isReadonly ? 'READONLY_OR_INSUFFICIENT_SCOPE' : undefined"
                :reason="
                  !isReadonly && rule.scope_type === 'shared_pool' && !isAdmin
                    ? '共享流量池规则仅超级管理员可删除'
                    : undefined
                "
              >
                <template #default="{ describedBy, title, disabled }">
                  <button
                    type="button"
                    class="cp-btn cp-btn-sm"
                    :disabled="disabled || deletingId === rule.id"
                    :aria-describedby="describedBy"
                    :title="title"
                    :data-testid="`delete-rule-btn-${rule.id}`"
                    @click="handleDeleteRule(rule)"
                  >
                    <CpIcon name="trash" :size="14" />
                    <span>删除</span>
                  </button>
                </template>
              </DisabledActionHint>
            </div>
          </article>
        </div>
      </template>
    </div>

    <!-- Rule Editor -->
    <div class="cp-card" data-testid="traffic-rule-editor-card">
      <div class="cp-traffic-header">
        <div>
          <h2 style="margin: 0; font-size: 16px">
            {{ editingRuleId ? `编辑流量策略 (${editingRuleId})` : '新建多级流量策略' }}
          </h2>
          <p class="cp-field-help">
            百分比规则采用整数交叉相乘 <code>used × 10000 ≥ (quota − reserve) × basisPoints</code>；十进制 GB/TB 与二进制 GiB/TiB 分列支持。
          </p>
        </div>
        <div class="cp-row-actions">
          <button
            type="button"
            class="cp-btn cp-btn-sm"
            :disabled="isReadonly"
            data-testid="apply-template-btn"
            @click="applyBuiltinTemplate"
          >
            应用内置模板 (70/85/90/95%)
          </button>
          <button
            v-if="editingRuleId"
            type="button"
            class="cp-btn cp-btn-sm"
            @click="resetForm"
          >
            取消编辑
          </button>
        </div>
      </div>

      <!-- Live Object -> Condition -> Action Preview -->
      <div class="cp-notice-box cp-notice-primary" style="margin-top: 12px" data-testid="rule-flow-preview">
        <strong>规则预览（对象 → 条件 → 动作）：</strong>
        <span class="cp-num">
          {{ formatScopeTypeName(form.scope_type) }} ({{ form.scope_id || '未选择' }})
          →
          {{ builtTiers.map((t) => `T${t.tier_order}: ${formatTierCondition(t)} → ${formatTierAction(t)}`).join('； ') }}
        </span>
      </div>

      <div
        v-if="validationErrors.length > 0"
        class="cp-notice-box cp-notice-danger"
        style="margin-top: 12px"
        role="alert"
        data-testid="rule-validation-errors"
      >
        <strong>校验未通过：</strong>
        <ul style="margin: 4px 0 0; padding-left: 18px">
          <li v-for="err in validationErrors" :key="err">{{ err }}</li>
        </ul>
      </div>

      <div
        v-if="hasTrapWarning"
        class="cp-notice-box cp-notice-warning"
        style="margin-top: 12px"
        role="status"
        data-testid="stop-then-destroy-trap-warning"
      >
        <strong>策略陷阱提示（NET-03）：</strong>
        实例停机（<code>stop</code>）后网络流量通常不再增长，若高一级配置为「更高阈值再销毁」，可能永远无法达到触发条件！
        建议使用「熔断停机后延迟销毁（<code>stop_then_delay_destroy</code>）」独立规则，并在停机前封存连续 3 个完整采样确认。
      </div>

      <form class="cp-form-stack" style="margin-top: 14px" @submit.prevent="handleSaveClick">
        <div class="cp-grid-3">
          <div class="cp-field-group">
            <label for="rule-scope-type">策略对象类型</label>
            <select
              id="rule-scope-type"
              v-model="form.scope_type"
              class="cp-select"
              :disabled="isReadonly || Boolean(editingRuleId)"
              data-testid="editor-scope-type"
            >
              <option value="instance">单实例 (instance)</option>
              <option value="user">用户个人配额 (user)</option>
              <option value="shared_pool" :disabled="!isAdmin">
                AWS 共享流量池 (shared_pool){{ !isAdmin ? ' [仅超管]' : '' }}
              </option>
            </select>
          </div>

          <div class="cp-field-group">
            <label for="rule-scope-id">作用目标对象</label>
            <select
              v-if="scopeTargetOptions.length > 0"
              id="rule-scope-id"
              v-model="form.scope_id"
              class="cp-select"
              :disabled="isReadonly || Boolean(editingRuleId)"
              data-testid="editor-scope-id"
            >
              <option value="" disabled>请选择目标</option>
              <option v-for="opt in scopeTargetOptions" :key="opt.id" :value="opt.id">
                {{ opt.label }}
              </option>
            </select>
            <input
              v-else
              id="rule-scope-id"
              v-model="form.scope_id"
              type="text"
              class="cp-input"
              placeholder="输入目标 ID"
              :disabled="isReadonly"
            />
          </div>

          <div class="cp-field-group">
            <label for="rule-countdown-minutes">自动销毁倒计时（分钟）</label>
            <input
              id="rule-countdown-minutes"
              v-model.number="form.countdown_minutes"
              type="number"
              min="1"
              max="10080"
              class="cp-input"
              :disabled="isReadonly"
            />
            <p class="cp-field-help">默认 30 分钟；支持 5 / 30 / 60 分钟或自定义（1..10080）</p>
          </div>
        </div>

        <!-- Tiers Editor: Object/Tier -> Condition -> Action -->
        <div class="cp-field-group">
          <div class="cp-row-actions" style="justify-content: space-between">
            <label>分级阈值列表（对象 → 条件 → 动作 · 严格升序校验）</label>
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="isReadonly"
              data-testid="add-tier-btn"
              @click="addTier"
            >
              <CpIcon name="plus" :size="14" />
              <span>添加阈值级别</span>
            </button>
          </div>

          <div
            v-for="(tier, idx) in form.tiers"
            :key="idx"
            class="cp-tier-row"
            :data-testid="`tier-row-${idx}`"
          >
            <div class="cp-field-group">
              <label>对象级别</label>
              <span class="cp-badge cp-num">T{{ idx + 1 }}</span>
            </div>

            <div class="cp-field-group">
              <label :for="`tier-kind-${idx}`">条件类型</label>
              <select
                :id="`tier-kind-${idx}`"
                v-model="tier.threshold_kind"
                class="cp-select"
                :disabled="isReadonly"
              >
                <option value="percent_bps">百分比 (基点 bps)</option>
                <option value="absolute_bytes">绝对流量 (bytes)</option>
              </select>
            </div>

            <div class="cp-field-group">
              <label :for="`tier-val-${idx}`">
                {{ tier.threshold_kind === 'percent_bps' ? '条件阈值 (% -> bps)' : '条件数值与单位' }}
              </label>
              <div v-if="tier.threshold_kind === 'percent_bps'" class="cp-row-actions">
                <input
                  :id="`tier-val-${idx}`"
                  v-model.number="tier.percent_input"
                  type="number"
                  min="0.01"
                  max="100"
                  step="0.01"
                  class="cp-input cp-num"
                  style="width: 110px"
                  :disabled="isReadonly"
                  :data-testid="`tier-percent-input-${idx}`"
                />
                <span class="cp-field-help cp-num">= {{ Math.round(tier.percent_input * 100) }} bps</span>
              </div>
              <div v-else class="cp-row-actions">
                <input
                  :id="`tier-val-${idx}`"
                  v-model.number="tier.abs_amount"
                  type="number"
                  min="1"
                  step="1"
                  class="cp-input cp-num"
                  style="width: 100px"
                  :disabled="isReadonly"
                />
                <select
                  v-model="tier.abs_unit"
                  class="cp-select"
                  style="width: 96px"
                  aria-label="绝对流量单位"
                  :disabled="isReadonly"
                >
                  <option value="GiB">GiB (2^30)</option>
                  <option value="TiB">TiB (2^40)</option>
                  <option value="GB">GB (10^9)</option>
                  <option value="TB">TB (10^12)</option>
                </select>
              </div>
            </div>

            <div class="cp-field-group">
              <label :for="`tier-reserve-${idx}`">预留缓冲 (Bytes)</label>
              <input
                :id="`tier-reserve-${idx}`"
                v-model.number="tier.reserve_bytes"
                type="number"
                min="0"
                class="cp-input cp-num"
                :disabled="isReadonly"
              />
            </div>

            <div class="cp-field-group">
              <label :for="`tier-action-${idx}`">→ 触发动作</label>
              <select
                :id="`tier-action-${idx}`"
                v-model="tier.action_mode"
                class="cp-select"
                :disabled="isReadonly"
                :data-testid="`tier-action-select-${idx}`"
              >
                <option value="notify_only">仅通知告警 (notify_only)</option>
                <option value="stop">熔断停机并通知 (stop)</option>
                <option value="destroy_notify">销毁并通知 (destroy_notify)</option>
                <option value="snapshot_then_destroy">快照成功后销毁 (snapshot_then_destroy)</option>
                <option value="stop_then_delay_destroy">停机后延迟销毁 (stop_then_delay_destroy)</option>
              </select>
              <input
                v-if="tier.action_mode === 'stop_then_delay_destroy'"
                v-model.number="tier.delay_after_stop_minutes"
                type="number"
                min="1"
                placeholder="停机后等待分钟"
                aria-label="停机后延迟销毁分钟数"
                class="cp-input cp-num"
                :disabled="isReadonly"
              />
            </div>

            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="isReadonly || form.tiers.length <= 1"
              @click="removeTier(idx)"
            >
              移除
            </button>
          </div>
        </div>

        <!-- User / Shared Pool target scope guards -->
        <div v-if="form.scope_type !== 'instance'" class="cp-grid-2">
          <div class="cp-field-group">
            <label for="rule-max-affected">单次最多影响台数</label>
            <input
              id="rule-max-affected"
              v-model.number="form.max_affected_instances"
              type="number"
              min="1"
              placeholder="留空不限"
              class="cp-input cp-num"
              :disabled="isReadonly"
            />
          </div>
          <div class="cp-field-group">
            <label for="rule-selection-order">实例动作顺序</label>
            <select
              id="rule-selection-order"
              v-model="form.selection_order"
              class="cp-select"
              :disabled="isReadonly"
            >
              <option value="highest_usage">优先按用量最高 (highest_usage)</option>
              <option value="lowest_usage">优先按用量最低 (lowest_usage)</option>
              <option value="newest_first">最新创建优先 (newest_first)</option>
              <option value="oldest_first">最早创建优先 (oldest_first)</option>
            </select>
          </div>
        </div>

        <!-- Shared pool explicit per-instance auto-destroy authorization -->
        <div
          v-if="form.scope_type === 'shared_pool' && isAdmin && instances.length > 0"
          class="cp-notice-box"
          data-testid="pool-rule-grants-box"
        >
          <strong>共享流量池逐实例显式自动销毁授权（默认关闭）：</strong>
          <div class="cp-row-actions" style="margin-top: 8px">
            <label
              v-for="inst in instances"
              :key="inst.id"
              class="cp-check-label"
              style="margin-right: 12px"
            >
              <input
                type="checkbox"
                :checked="form.authorized_instance_ids.includes(inst.id)"
                @change="toggleArrayId(form.authorized_instance_ids, inst.id)"
              />
              <span>{{ inst.alias }} (gen={{ inst.generation }})</span>
            </label>
          </div>
        </div>

        <div class="cp-row-actions">
          <label class="cp-check-label">
            <input v-model="form.enabled" type="checkbox" :disabled="isReadonly" />
            <span>启用此策略规则</span>
          </label>
          <label class="cp-check-label">
            <input v-model="form.accelerate_collection" type="checkbox" :disabled="isReadonly" />
            <span>临近阈值缩短 300s 采集间隔</span>
          </label>
          <label class="cp-check-label">
            <input v-model="form.block_create_on_exceed" type="checkbox" :disabled="isReadonly" />
            <span>超限后限制新建实例</span>
          </label>

          <DisabledActionHint
            id="rule-auto-destroy-toggle"
            :disabled="isReadonly || !hasEmergencyChannel"
            :reason-code="
              isReadonly
                ? 'READONLY_OR_INSUFFICIENT_SCOPE'
                : !hasEmergencyChannel
                  ? 'EMERGENCY_CHANNEL_MISSING'
                  : undefined
            "
          >
            <template #default="{ describedBy, title, disabled }">
              <label class="cp-check-label" :title="title">
                <input
                  v-model="form.auto_destroy_enabled"
                  type="checkbox"
                  :disabled="disabled"
                  :aria-describedby="describedBy"
                  data-testid="auto-destroy-checkbox"
                />
                <span style="color: var(--cp-danger); font-weight: 600">
                  启用自动销毁（需重认证与确认令牌）
                </span>
              </label>
            </template>
          </DisabledActionHint>
        </div>

        <div class="cp-row-actions">
          <DisabledActionHint
            id="save-traffic-rule"
            :disabled="isReadonly"
            reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
          >
            <template #default="{ describedBy, title, disabled }">
              <button
                type="submit"
                class="cp-btn cp-btn-primary"
                :disabled="disabled || saving"
                :aria-describedby="describedBy"
                :title="title"
                :aria-busy="saving"
                data-testid="save-rule-btn"
              >
                {{ saving ? '保存中…' : editingRuleId ? '保存修改' : '创建流量策略' }}
              </button>
            </template>
          </DisabledActionHint>
        </div>
      </form>
    </div>

    <ConfirmDangerModal
      :open="dangerModalOpen"
      mode="high_risk"
      title="确认启用自动销毁流量策略（高危操作）"
      :resource-name="`${form.scope_type}:${form.scope_id}`"
      impact-summary="启用自动销毁或销毁动作级联策略后，连续 3 个完整新采样周期确认且发出有效预告回执后，将在倒计时结束时触发不可逆云端 DeleteInstance。"
      billing-notice="停机期间实例仍按月计费；自动销毁前需确保目标实例已解除销毁保护锁，否则将在最终复核阶段安全拦截。"
      require-confirm-text
      expected-confirm-text="确认启用自动销毁"
      :loading="saving"
      @close="dangerModalOpen = false"
      @request-reauth="ensureTrafficReauth('高危操作 5 分钟安全重认证')"
      @confirm="commitSave(true)"
    />
  </section>
</template>

<style scoped>
.cp-rule-flow-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.cp-rule-flow-card {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 16px;
  border: 1px solid var(--cp-border);
  border-radius: var(--cp-radius-compact);
  background: var(--cp-surface-muted);
}

.cp-rule-flow-main {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  gap: 14px;
  flex: 1 1 560px;
  min-width: 0;
}

.cp-rule-col {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 160px;
  flex: 1 1 180px;
}

.cp-rule-col-label {
  font-size: 12px;
  font-weight: 700;
  color: var(--cp-text-muted);
  text-transform: uppercase;
  letter-spacing: 0.03em;
}

.cp-rule-arrow {
  align-self: center;
  font-size: 18px;
  font-weight: 700;
  color: var(--cp-primary);
}

.cp-rule-flow-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.cp-inline-link {
  color: var(--cp-primary);
  font-weight: 700;
  margin-left: 6px;
}

@media (max-width: 767px) {
  .cp-rule-arrow {
    display: none;
  }
}
</style>
