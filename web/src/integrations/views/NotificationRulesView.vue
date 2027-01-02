<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { announceStatus, markDataFresh, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import IntegrationsModal from '../components/IntegrationsModal.vue'
import NotificationsNavTabs from '../components/NotificationsNavTabs.vue'
import { integrationsApi } from '../api'
import '../integrations.css'
import {
  COMMON_TIMEZONES,
  NOTIFICATION_EVENT_CATEGORIES,
  SEVERITY_META,
  type SeverityLevel,
} from '../helpers'

const auth = useAuthStore()
const canWrite = computed(() => !auth.isReadonly.value)

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
let loadSeq = 0

const rules = ref<ApiSchemas['NotificationRule'][]>([])
const channels = ref<ApiSchemas['NotificationChannel'][]>([])

const modalOpen = ref(false)
const modalMode = ref<'create' | 'edit'>('create')
const editingRule = ref<ApiSchemas['NotificationRule'] | null>(null)
const modalBusy = ref(false)
const formError = ref('')

const form = reactive({
  channel_id: '',
  categories: ['destroy', 'traffic', 'dns', 'permission', 'job'] as string[],
  min_severity: 'warning' as SeverityLevel,
  quiet_hours_enabled: false,
  quiet_hours_start: '23:00',
  quiet_hours_end: '07:00',
  timezone: auth.state.user?.timezone || 'Asia/Shanghai',
  urgent_bypass_quiet_hours: true,
  enabled: true,
})

const deleteTarget = ref<ApiSchemas['NotificationRule'] | null>(null)
const deleteBusy = ref(false)

const channelMap = computed(() => {
  const m = new Map<string, ApiSchemas['NotificationChannel']>()
  for (const ch of channels.value) m.set(ch.id, ch)
  return m
})

const categoryLabelMap = computed(() => {
  const m = new Map<string, string>()
  for (const c of NOTIFICATION_EVENT_CATEGORIES) m.set(c.key, c.label)
  return m
})

function channelLabel(id: string): string {
  const ch = channelMap.value.get(id)
  return ch ? `${ch.name} (${ch.kind})` : id
}

function categoryLabel(key: string): string {
  return categoryLabelMap.value.get(key) ?? key
}

async function loadData(isRefresh = false) {
  const seq = ++loadSeq
  if (isRefresh && rules.value.length > 0) {
    refreshing.value = true
  } else {
    loading.value = true
  }
  localError.value = null
  try {
    const [rRes, cRes] = await Promise.all([
      integrationsApi.listNotificationRules({ limit: 100, sort_by: 'id', sort_dir: 'asc' }),
      integrationsApi.listNotificationChannels({ limit: 100 }),
    ])
    if (seq !== loadSeq) return
    rules.value = rRes.items
    channels.value = cRes.items
    markDataFresh()
  } catch (err) {
    if (seq !== loadSeq) return
    if (err instanceof ApiError) localError.value = err
  } finally {
    if (seq === loadSeq) {
      loading.value = false
      refreshing.value = false
    }
  }
}

function openCreateModal() {
  if (!canWrite.value) return
  modalMode.value = 'create'
  editingRule.value = null
  form.channel_id = channels.value[0]?.id ?? ''
  form.categories = ['destroy', 'traffic', 'dns', 'permission', 'job']
  form.min_severity = 'warning'
  form.quiet_hours_enabled = false
  form.quiet_hours_start = '23:00'
  form.quiet_hours_end = '07:00'
  form.timezone = auth.state.user?.timezone || 'Asia/Shanghai'
  form.urgent_bypass_quiet_hours = true
  form.enabled = true
  formError.value = ''
  modalOpen.value = true
}

function openEditModal(rule: ApiSchemas['NotificationRule']) {
  if (!canWrite.value) return
  modalMode.value = 'edit'
  editingRule.value = rule
  form.channel_id = rule.channel_id
  form.categories = [...rule.categories]
  form.min_severity = rule.min_severity
  form.quiet_hours_enabled = Boolean(rule.quiet_hours_start && rule.quiet_hours_end)
  form.quiet_hours_start = rule.quiet_hours_start || '23:00'
  form.quiet_hours_end = rule.quiet_hours_end || '07:00'
  form.timezone = rule.timezone || auth.state.user?.timezone || 'Asia/Shanghai'
  form.urgent_bypass_quiet_hours = rule.urgent_bypass_quiet_hours
  form.enabled = rule.enabled
  formError.value = ''
  modalOpen.value = true
}

async function handleSaveRule() {
  if (!canWrite.value || modalBusy.value) return
  formError.value = ''
  if (!form.channel_id) {
    formError.value = '请选择目标通知渠道'
    return
  }
  if (form.categories.length === 0) {
    formError.value = '请至少选择一个事件分类'
    return
  }
  const hhmm = /^([01][0-9]|2[0-3]):[0-5][0-9]$/
  if (form.quiet_hours_enabled) {
    if (!hhmm.test(form.quiet_hours_start) || !hhmm.test(form.quiet_hours_end)) {
      formError.value = '免打扰起止时间格式必须为 HH:MM（00:00 ~ 23:59）'
      return
    }
  }

  const body: ApiSchemas['NotificationRule'] = {
    id: editingRule.value?.id ?? '',
    owner_user_id: editingRule.value?.owner_user_id ?? auth.state.user?.id ?? '',
    channel_id: form.channel_id,
    categories: [...form.categories],
    min_severity: form.min_severity,
    quiet_hours_start: form.quiet_hours_enabled ? form.quiet_hours_start : null,
    quiet_hours_end: form.quiet_hours_enabled ? form.quiet_hours_end : null,
    timezone: form.timezone,
    urgent_bypass_quiet_hours: form.urgent_bypass_quiet_hours,
    enabled: form.enabled,
  }

  modalBusy.value = true
  localError.value = null
  try {
    if (modalMode.value === 'edit' && editingRule.value) {
      const updated = await integrationsApi.updateNotificationRule(editingRule.value.id, body)
      rules.value = rules.value.map((r) => (r.id === updated.id ? updated : r))
      notice.value = '已更新事件订阅与免打扰规则。'
    } else {
      const created = await integrationsApi.createNotificationRule(body)
      rules.value = [...rules.value, created]
      notice.value = '已创建事件订阅规则。'
    }
    markDataFresh()
    announceStatus(notice.value, 'polite')
    modalOpen.value = false
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    modalBusy.value = false
  }
}

async function confirmDeleteRule() {
  if (!canWrite.value || !deleteTarget.value || deleteBusy.value) return
  const target = deleteTarget.value
  deleteBusy.value = true
  localError.value = null
  try {
    await integrationsApi.deleteNotificationRule(target.id)
    rules.value = rules.value.filter((r) => r.id !== target.id)
    notice.value = '已删除通知订阅规则。'
    announceStatus(notice.value, 'polite')
    deleteTarget.value = null
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    deleteBusy.value = false
  }
}

onMounted(() => {
  void loadData(false)
})
</script>

<template>
  <section class="cp-page" data-testid="notifications-rules-view">
    <PageHeader
      title="事件订阅与免打扰规则"
      :count="rules.length"
      :count-label="`共 ${rules.length} 条规则`"
      subtitle="按事件分类、最低严重级别、目标渠道与免打扰时段管理推送策略；高危与销毁预告可配置穿透免打扰静默期。"
      show-bell-link
    >
      <template #actions>
        <button
          type="button"
          class="cp-btn"
          :disabled="loading || refreshing"
          :aria-busy="refreshing"
          @click="loadData(true)"
        >
          <CpIcon name="refresh" :size="16" />
          <span>{{ refreshing ? '刷新中…' : '刷新' }}</span>
        </button>
        <DisabledActionHint
          id="create-rule-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, title, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-hero cp-btn-primary"
              data-testid="open-create-rule-btn"
              :disabled="disabled"
              :aria-describedby="describedBy"
              :title="title"
              @click="openCreateModal"
            >
              <CpIcon name="plus" :size="18" />
              <span>新增订阅规则</span>
            </button>
          </template>
        </DisabledActionHint>
      </template>

      <template #below>
        <NotificationsNavTabs />
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" allow-retry @dismiss="localError = null" @retry="loadData(true)" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="rules-notice">
      {{ notice }}
    </div>

    <div v-if="loading" class="cp-table-card" style="padding: 20px" aria-busy="true">
      <div class="cp-skeleton-line" style="width: 45%; margin-bottom: 12px" />
      <div class="cp-skeleton-row" style="margin-bottom: 10px" />
      <div class="cp-skeleton-row" />
    </div>

    <EmptyState
      v-else-if="rules.length === 0"
      icon="notifications"
      title="暂未配置事件订阅与免打扰规则"
      description="将创建、销毁预告、流量熔断、DDNS 冲突等事件路由到已配置的通知渠道，并设定免打扰与紧急穿透策略。"
      data-testid="rules-empty"
    >
      <template #actions>
        <button v-if="canWrite" type="button" class="cp-btn cp-btn-primary" @click="openCreateModal">
          创建首条订阅规则
        </button>
      </template>
    </EmptyState>

    <template v-else>
      <div class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table" aria-label="通知订阅规则列表">
            <thead>
              <tr>
                <th>订阅事件分类</th>
                <th>最低级别</th>
                <th>目标渠道</th>
                <th>免打扰窗口与紧急例外</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="r in rules" :key="r.id" :data-testid="`rule-row-${r.id}`">
                <td>
                  <div class="cp-chip-list">
                    <span v-for="cat in r.categories" :key="cat" class="cp-badge">
                      {{ categoryLabel(cat) }}
                    </span>
                  </div>
                </td>
                <td>
                  <span :class="SEVERITY_META[r.min_severity].badgeClass">
                    {{ SEVERITY_META[r.min_severity].icon }} {{ SEVERITY_META[r.min_severity].label }}
                  </span>
                </td>
                <td><strong>{{ channelLabel(r.channel_id) }}</strong></td>
                <td>
                  <span v-if="r.quiet_hours_start && r.quiet_hours_end" class="cp-num">
                    {{ r.quiet_hours_start }} ~ {{ r.quiet_hours_end }} ({{ r.timezone || 'UTC' }})
                  </span>
                  <span v-else class="cp-field-help">全天接收（未设免打扰）</span>
                  <div class="cp-field-help">
                    {{ r.urgent_bypass_quiet_hours ? '✓ 紧急事件绕过免打扰' : '严格静默（不绕过）' }}
                  </div>
                </td>
                <td>
                  <span :class="r.enabled ? 'cp-badge cp-badge-success' : 'cp-badge'">
                    <span class="cp-status-dot" :class="r.enabled ? 'cp-status-dot--success' : 'cp-status-dot--neutral'" />
                    {{ r.enabled ? '启用' : '停用' }}
                  </span>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <DisabledActionHint
                      :id="`edit-rule-hint-${r.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :data-testid="`edit-rule-${r.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="openEditModal(r)"
                        >
                          编辑
                        </button>
                      </template>
                    </DisabledActionHint>
                    <DisabledActionHint
                      :id="`delete-rule-hint-${r.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-danger"
                          :data-testid="`delete-rule-${r.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="deleteTarget = r"
                        >
                          删除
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

      <div class="cp-mobile-cards" aria-label="通知规则卡片列表">
        <article v-for="r in rules" :key="`m-${r.id}`" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong>{{ channelLabel(r.channel_id) }}</strong>
            <span :class="SEVERITY_META[r.min_severity].badgeClass">
              {{ SEVERITY_META[r.min_severity].label }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">订阅分类</span>
            <span>{{ r.categories.map(categoryLabel).join('、') }}</span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">免打扰</span>
            <span class="cp-num">
              {{ r.quiet_hours_start && r.quiet_hours_end ? `${r.quiet_hours_start}~${r.quiet_hours_end}` : '未开启' }}
              · {{ r.urgent_bypass_quiet_hours ? '紧急穿透' : '严格静默' }}
            </span>
          </div>
          <div class="cp-row-actions">
            <button type="button" class="cp-btn cp-btn-sm" :disabled="!canWrite" @click="openEditModal(r)">编辑</button>
            <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="!canWrite" @click="deleteTarget = r">删除</button>
          </div>
        </article>
      </div>
    </template>

    <IntegrationsModal
      :open="modalOpen"
      :title="modalMode === 'create' ? '新增通知订阅规则' : '编辑通知订阅规则'"
      wide
      @close="modalOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="handleSaveRule">
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="rule-channel-select">目标通知渠道</label>
            <select
              id="rule-channel-select"
              v-model="form.channel_id"
              class="cp-select"
              required
              data-testid="rule-channel-select"
            >
              <option value="" disabled>请选择渠道</option>
              <option v-for="ch in channels" :key="ch.id" :value="ch.id">
                {{ ch.name }} ({{ ch.kind }})
              </option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="rule-severity-select">最低严重级别</label>
            <select
              id="rule-severity-select"
              v-model="form.min_severity"
              class="cp-select"
              data-testid="rule-severity-select"
            >
              <option value="info">info（全部消息）</option>
              <option value="warning">warning（警告及以上）</option>
              <option value="high">high（高危及以上）</option>
              <option value="critical">critical（仅紧急告警）</option>
            </select>
          </div>
        </div>

        <div class="cp-field-group">
          <label>订阅事件分类</label>
          <div class="cp-checkbox-grid">
            <label v-for="cat in NOTIFICATION_EVENT_CATEGORIES" :key="cat.key" class="cp-checkbox-row">
              <input v-model="form.categories" type="checkbox" :value="cat.key" :data-testid="`rule-cat-${cat.key}`" />
              <span>{{ cat.label }}</span>
            </label>
          </div>
        </div>

        <div class="cp-card" style="padding: 14px; background: var(--cp-surface-muted); box-shadow: none">
          <label class="cp-checkbox-row" style="margin-bottom: 8px">
            <input v-model="form.quiet_hours_enabled" type="checkbox" data-testid="rule-quiet-enabled-checkbox" />
            <span>启用免打扰时段 (Quiet Hours)</span>
          </label>
          <div v-if="form.quiet_hours_enabled" class="cp-grid-3">
            <div class="cp-field-group">
              <label for="rule-quiet-start">开始时间 (HH:MM)</label>
              <input id="rule-quiet-start" v-model="form.quiet_hours_start" class="cp-input" placeholder="23:00" data-testid="rule-quiet-start" />
            </div>
            <div class="cp-field-group">
              <label for="rule-quiet-end">结束时间 (HH:MM)</label>
              <input id="rule-quiet-end" v-model="form.quiet_hours_end" class="cp-input" placeholder="07:00" data-testid="rule-quiet-end" />
            </div>
            <div class="cp-field-group">
              <label for="rule-timezone">本地时区</label>
              <select id="rule-timezone" v-model="form.timezone" class="cp-select" data-testid="rule-timezone-select">
                <option v-for="tz in COMMON_TIMEZONES" :key="tz" :value="tz">{{ tz }}</option>
              </select>
            </div>
          </div>
          <label class="cp-checkbox-row" style="margin-top: 8px">
            <input v-model="form.urgent_bypass_quiet_hours" type="checkbox" data-testid="rule-urgent-bypass-checkbox" />
            <span>允许 critical / 自动销毁倒计时预告绕过免打扰时段</span>
          </label>
        </div>

        <label class="cp-checkbox-row">
          <input v-model="form.enabled" type="checkbox" data-testid="rule-enabled-checkbox" />
          <span>启用此订阅规则</span>
        </label>

        <p v-if="formError" class="cp-field-error" role="alert">{{ formError }}</p>

        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="modalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="modalBusy" data-testid="rule-submit-btn">
            {{ modalBusy ? '保存中…' : '保存订阅规则' }}
          </button>
        </div>
      </form>
    </IntegrationsModal>

    <ConfirmDangerModal
      :open="deleteTarget !== null"
      mode="remove_monitoring"
      title="删除通知订阅规则"
      :resource-name="deleteTarget ? channelLabel(deleteTarget.channel_id) : ''"
      impact-summary="删除后该渠道将不再接收对应分类与级别的自动告警推送。"
      :requires-reauth="false"
      :require-confirm-text="false"
      :loading="deleteBusy"
      @close="deleteTarget = null"
      @confirm="confirmDeleteRule"
    />
  </section>
</template>
