<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { announceStatus, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import IntegrationsModal from '../components/IntegrationsModal.vue'
import NotificationsNavTabs from '../components/NotificationsNavTabs.vue'
import { acquireConfirmationToken, integrationsApi } from '../api'
import '../integrations.css'
import {
  DELIVERY_STATUS_META,
  formatUtcDateTime,
  maskSecretDisplay,
  NOTIFICATION_CHANNEL_KINDS,
  NOTIFICATION_CHANNEL_META,
  type NotificationChannelKind,
} from '../helpers'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)
const canWrite = computed(() => !auth.isReadonly.value)

const loading = ref(true)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const channels = ref<ApiSchemas['NotificationChannel'][]>([])
const kindFilter = ref<'' | NotificationChannelKind>('')
const testingId = ref<string | null>(null)
const latestTestReceipt = ref<ApiSchemas['NotificationDelivery'] | null>(null)

// Create / Edit modal
const modalOpen = ref(false)
const modalMode = ref<'create' | 'edit'>('create')
const editingChannel = ref<ApiSchemas['NotificationChannel'] | null>(null)
const modalBusy = ref(false)
const formError = ref('')

const form = reactive({
  name: '',
  kind: 'telegram' as NotificationChannelKind,
  enabled: true,
  is_system_fault_recipient: false,
})
const configInputs = reactive<Record<string, string>>({})

const deleteTarget = ref<ApiSchemas['NotificationChannel'] | null>(null)
const deleteBusy = ref(false)

const currentMeta = computed(() => NOTIFICATION_CHANNEL_META[form.kind])

const filteredChannels = computed(() => {
  if (!kindFilter.value) return channels.value
  return channels.value.filter((c) => c.kind === kindFilter.value)
})

function resetConfigInputs(kind: NotificationChannelKind, isEdit = false) {
  for (const key of Object.keys(configInputs)) {
    delete configInputs[key]
  }
  for (const field of NOTIFICATION_CHANNEL_META[kind].fields) {
    // Strictly never pre-fill stored secret tokens/passwords/webhooks in plain text
    configInputs[field.key] = isEdit || field.secret ? '' : field.defaultValue ?? ''
  }
}

function handleKindChange(kind: NotificationChannelKind) {
  form.kind = kind
  resetConfigInputs(kind, modalMode.value === 'edit')
}

function openCreateModal() {
  if (!canWrite.value) return
  modalMode.value = 'create'
  editingChannel.value = null
  form.name = ''
  form.kind = 'telegram'
  form.enabled = true
  form.is_system_fault_recipient = false
  formError.value = ''
  resetConfigInputs('telegram', false)
  modalOpen.value = true
}

function openEditModal(ch: ApiSchemas['NotificationChannel']) {
  if (!canWrite.value) return
  modalMode.value = 'edit'
  editingChannel.value = ch
  form.name = ch.name
  form.kind = ch.kind
  form.enabled = ch.enabled
  form.is_system_fault_recipient = ch.is_system_fault_recipient
  formError.value = ''
  // Never populate stored secrets in plain text on edit
  resetConfigInputs(ch.kind, true)
  modalOpen.value = true
}

async function loadChannels() {
  loading.value = true
  localError.value = null
  try {
    const res = await integrationsApi.listNotificationChannels({
      limit: 100,
      sort_by: 'created_at',
      sort_dir: 'desc',
    })
    channels.value = res.items
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function handleSaveChannel() {
  if (!canWrite.value || modalBusy.value) return
  formError.value = ''
  const name = form.name.trim()
  if (!name) {
    formError.value = '请填写通知渠道名称'
    return
  }

  const meta = NOTIFICATION_CHANNEL_META[form.kind]
  const config: Record<string, unknown> = {}
  for (const field of meta.fields) {
    const raw = (configInputs[field.key] ?? '').trim()
    if (modalMode.value === 'create' && field.requiredOnCreate && !raw) {
      formError.value = `请填写必填配置项：${field.label}`
      return
    }
    if (!raw) continue
    if (field.inputType === 'number') {
      const n = Number.parseInt(raw, 10)
      if (!Number.isFinite(n) || n <= 0) {
        formError.value = `${field.label} 必须为正整数`
        return
      }
      config[field.key] = n
    } else if (field.key === 'to_addresses') {
      config[field.key] = raw
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    } else {
      config[field.key] = raw
    }
  }

  const body: ApiSchemas['CreateNotificationChannelRequest'] = {
    name,
    kind: form.kind,
    enabled: form.enabled,
    is_system_fault_recipient: isAdmin.value ? form.is_system_fault_recipient : false,
    config,
  }

  modalBusy.value = true
  localError.value = null
  try {
    const isEdit = modalMode.value === 'edit' && editingChannel.value !== null
    const token = await acquireConfirmationToken({
      action: isEdit ? 'notification_channel.update' : 'notification_channel.create',
      actionLabel: isEdit ? `更新通知渠道「${name}」` : `新增通知渠道「${name}」`,
      resources: isEdit && editingChannel.value
        ? [{ resource_type: 'user', resource_id: editingChannel.value.id, generation: 1 }]
        : [],
      params: body,
    })
    if (!token) return
    if (isEdit && editingChannel.value) {
      const updated = await integrationsApi.updateNotificationChannel(editingChannel.value.id, body, token)
      channels.value = channels.value.map((c) => (c.id === updated.id ? updated : c))
      notice.value = `已更新通知渠道「${updated.name}」。`
    } else {
      const created = await integrationsApi.createNotificationChannel(body, token)
      channels.value = [created, ...channels.value]
      notice.value = `已新增通知渠道「${created.name}」。`
    }
    announceStatus(notice.value, 'polite')
    modalOpen.value = false
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    modalBusy.value = false
  }
}

async function handleTestChannel(ch: ApiSchemas['NotificationChannel']) {
  if (!canWrite.value || testingId.value) return
  testingId.value = ch.id
  localError.value = null
  try {
    const delivery = await integrationsApi.testNotificationChannel(ch.id)
    latestTestReceipt.value = delivery
    const ok = delivery.status === 'accepted' || delivery.status === 'delivered'
    channels.value = channels.value.map((c) =>
      c.id === ch.id
        ? { ...c, last_tested_at: new Date().toISOString(), last_test_ok: ok }
        : c,
    )
    notice.value = `渠道「${ch.name}」测试发送回执：${DELIVERY_STATUS_META[delivery.status].label}${delivery.receipt_id ? ` (回执 ${delivery.receipt_id})` : ''}`
    announceStatus(notice.value, ok ? 'polite' : 'assertive')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    testingId.value = null
  }
}

async function confirmDeleteChannel() {
  if (!canWrite.value || !deleteTarget.value || deleteBusy.value) return
  const target = deleteTarget.value
  deleteBusy.value = true
  localError.value = null
  try {
    const token = await acquireConfirmationToken({
      action: 'notification_channel.delete',
      actionLabel: `删除通知渠道「${target.name}」`,
      resources: [{ resource_type: 'user', resource_id: target.id, generation: 1 }],
      params: {},
    })
    if (!token) return
    await integrationsApi.deleteNotificationChannel(target.id, token)
    channels.value = channels.value.filter((c) => c.id !== target.id)
    notice.value = `已删除通知渠道「${target.name}」。`
    announceStatus(notice.value, 'polite')
    deleteTarget.value = null
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    deleteBusy.value = false
  }
}

onMounted(() => {
  void loadChannels()
})
</script>

<template>
  <section class="cp-int-page" data-testid="notifications-channels-view">
    <header class="cp-int-header">
      <div class="cp-int-title-group">
        <DataFreshnessBadge :updated-at="updatedAt" label="渠道配置刷新" />
        <h1>通知渠道配置</h1>
        <p class="cp-int-subtitle">
          配置 Telegram、Bark、Mail SMTP、Discord 与自定义通知 Webhook；支持即时测试发送与管理员系统故障接收人标记。
        </p>
      </div>
      <div class="cp-int-actions">
        <button
          type="button"
          class="cp-btn"
          data-testid="refresh-channels-btn"
          :disabled="loading"
          @click="loadChannels"
        >
          ↻ 刷新
        </button>
        <DisabledActionHint
          id="create-channel-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, title, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-primary"
              data-testid="open-create-channel-btn"
              :disabled="disabled"
              :aria-describedby="describedBy"
              :title="title"
              @click="openCreateModal"
            >
              + 新增通知渠道
            </button>
          </template>
        </DisabledActionHint>
      </div>
    </header>

    <NotificationsNavTabs />

    <ErrorBanner :error="localError" allow-retry @dismiss="localError = null" @retry="loadChannels" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="channels-notice">
      {{ notice }}
    </div>

    <div
      v-if="latestTestReceipt"
      class="cp-notice-box cp-notice-primary"
      role="status"
      data-testid="channel-test-receipt"
    >
      <strong>最近测试投递回执：</strong>
      <span>状态 {{ DELIVERY_STATUS_META[latestTestReceipt.status].label }}</span>
      <span v-if="latestTestReceipt.receipt_id"> · 回执 ID <code>{{ latestTestReceipt.receipt_id }}</code></span>
      <span> · 尝试次数 {{ latestTestReceipt.attempt_count }}</span>
      <span v-if="latestTestReceipt.last_error"> · 错误：{{ latestTestReceipt.last_error }}</span>
    </div>

    <div class="cp-card">
      <div class="cp-filter-bar">
        <div class="cp-filter-item">
          <label for="channel-kind-filter">按渠道类型筛选</label>
          <select id="channel-kind-filter" v-model="kindFilter" class="cp-select" data-testid="channel-kind-filter">
            <option value="">全部 5 种渠道</option>
            <option v-for="k in NOTIFICATION_CHANNEL_KINDS" :key="k" :value="k">
              {{ NOTIFICATION_CHANNEL_META[k].label }}
            </option>
          </select>
        </div>
        <div class="cp-chip-list" aria-label="支持的通知渠道">
          <span v-for="k in NOTIFICATION_CHANNEL_KINDS" :key="k" class="cp-badge">
            {{ NOTIFICATION_CHANNEL_META[k].shortLabel }}
          </span>
        </div>
      </div>
    </div>

    <div v-if="loading" class="cp-card" aria-busy="true" data-testid="channels-loading">
      <div class="cp-skeleton-line" style="width: 45%; margin-bottom: 10px" />
      <div class="cp-skeleton-line" style="width: 90%" />
    </div>

    <div v-else-if="filteredChannels.length === 0" class="cp-card cp-empty-state" data-testid="channels-empty">
      <p>暂无已配置的通知渠道。</p>
      <button v-if="canWrite" type="button" class="cp-btn cp-btn-primary" @click="openCreateModal">
        配置首个通知渠道
      </button>
    </div>

    <template v-else>
      <div class="cp-card cp-table-wrap">
        <table class="cp-table" aria-label="通知渠道列表">
          <thead>
            <tr>
              <th>渠道名称</th>
              <th>类型</th>
              <th>脱敏目标</th>
              <th>角色与状态</th>
              <th>最近测试</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="ch in filteredChannels" :key="ch.id" :data-testid="`channel-row-${ch.id}`">
              <td>
                <strong>{{ ch.name }}</strong>
                <div class="cp-field-help">ID: <code>{{ ch.id }}</code></div>
              </td>
              <td>
                <span class="cp-badge cp-badge-primary">{{ NOTIFICATION_CHANNEL_META[ch.kind]?.label ?? ch.kind }}</span>
              </td>
              <td>
                <code :data-testid="`channel-masked-target-${ch.id}`">{{ maskSecretDisplay(ch.masked_target) }}</code>
              </td>
              <td>
                <div class="cp-chip-list">
                  <span :class="ch.enabled ? 'cp-badge cp-badge-success' : 'cp-badge'">
                    {{ ch.enabled ? '✓ 已启用' : '已停用' }}
                  </span>
                  <span v-if="ch.is_system_fault_recipient" class="cp-badge cp-badge-warning">
                    ★ 系统故障接收人
                  </span>
                </div>
              </td>
              <td>
                <span v-if="ch.last_test_ok === true" class="cp-badge cp-badge-success">✓ 发送成功</span>
                <span v-else-if="ch.last_test_ok === false" class="cp-badge cp-badge-danger">✕ 发送失败</span>
                <span v-else class="cp-badge">未测试</span>
                <div class="cp-field-help">{{ formatUtcDateTime(ch.last_tested_at) }}</div>
              </td>
              <td>
                <div class="cp-row-actions">
                  <DisabledActionHint
                    :id="`test-channel-hint-${ch.id}`"
                    :disabled="!canWrite"
                    reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                  >
                    <template #default="{ describedBy, title, disabled }">
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-primary"
                        :data-testid="`test-channel-${ch.id}`"
                        :disabled="disabled || testingId === ch.id"
                        :aria-describedby="describedBy"
                        :title="title"
                        @click="handleTestChannel(ch)"
                      >
                        {{ testingId === ch.id ? '发送中…' : '测试发送' }}
                      </button>
                    </template>
                  </DisabledActionHint>
                  <DisabledActionHint
                    :id="`edit-channel-hint-${ch.id}`"
                    :disabled="!canWrite"
                    reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                  >
                    <template #default="{ describedBy, title, disabled }">
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm"
                        :data-testid="`edit-channel-${ch.id}`"
                        :disabled="disabled"
                        :aria-describedby="describedBy"
                        :title="title"
                        @click="openEditModal(ch)"
                      >
                        编辑
                      </button>
                    </template>
                  </DisabledActionHint>
                  <DisabledActionHint
                    :id="`delete-channel-hint-${ch.id}`"
                    :disabled="!canWrite"
                    reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                  >
                    <template #default="{ describedBy, title, disabled }">
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-danger"
                        :data-testid="`delete-channel-${ch.id}`"
                        :disabled="disabled"
                        :aria-describedby="describedBy"
                        :title="title"
                        @click="deleteTarget = ch"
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

      <div class="cp-mobile-cards" aria-label="通知渠道卡片列表">
        <article v-for="ch in filteredChannels" :key="`m-${ch.id}`" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong>{{ ch.name }}</strong>
            <span class="cp-badge cp-badge-primary">{{ NOTIFICATION_CHANNEL_META[ch.kind]?.shortLabel ?? ch.kind }}</span>
          </div>
          <div class="cp-mobile-card-row">
            <span>脱敏目标</span>
            <code>{{ maskSecretDisplay(ch.masked_target) }}</code>
          </div>
          <div class="cp-row-actions">
            <button
              type="button"
              class="cp-btn cp-btn-sm cp-btn-primary"
              :disabled="!canWrite || testingId === ch.id"
              @click="handleTestChannel(ch)"
            >
              测试发送
            </button>
            <button type="button" class="cp-btn cp-btn-sm" :disabled="!canWrite" @click="openEditModal(ch)">
              编辑
            </button>
          </div>
        </article>
      </div>
    </template>

    <IntegrationsModal
      :open="modalOpen"
      :title="modalMode === 'create' ? '新增通知渠道' : `编辑通知渠道：${editingChannel?.name ?? ''}`"
      wide
      @close="modalOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="handleSaveChannel">
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="channel-name-input">渠道名称</label>
            <input
              id="channel-name-input"
              v-model="form.name"
              class="cp-input"
              required
              placeholder="例如 个人 Telegram 告警"
              data-testid="channel-name-input"
            />
          </div>
          <div class="cp-field-group">
            <label for="channel-kind-select">渠道类型</label>
            <select
              id="channel-kind-select"
              :value="form.kind"
              class="cp-select"
              :disabled="modalMode === 'edit'"
              data-testid="channel-kind-select"
              @change="handleKindChange(($event.target as HTMLSelectElement).value as NotificationChannelKind)"
            >
              <option v-for="k in NOTIFICATION_CHANNEL_KINDS" :key="k" :value="k">
                {{ NOTIFICATION_CHANNEL_META[k].label }}
              </option>
            </select>
          </div>
        </div>

        <p class="cp-notice-box cp-notice-primary">{{ currentMeta.description }}</p>

        <div
          v-if="modalMode === 'edit' && editingChannel"
          class="cp-notice-box"
          data-testid="channel-edit-secret-notice"
        >
          当前脱敏目标：<code>{{ maskSecretDisplay(editingChannel.masked_target) }}</code>。
          出于安全合规要求，编辑模式下<strong>永不明文回显</strong>已保存的 Token、SMTP 密码或 Webhook 密钥；留空表示保持原有密文不变。
        </div>

        <div v-for="field in currentMeta.fields" :key="field.key" class="cp-field-group">
          <label :for="`channel-cfg-${field.key}`">
            {{ field.label }}
            <span v-if="modalMode === 'create' && field.requiredOnCreate" style="color: var(--cp-danger)">*</span>
          </label>
          <select
            v-if="field.inputType === 'select' && field.options"
            :id="`channel-cfg-${field.key}`"
            v-model="configInputs[field.key]"
            class="cp-select"
            :data-testid="`channel-cfg-input-${field.key}`"
          >
            <option v-for="opt in field.options" :key="opt.value" :value="opt.value">
              {{ opt.label }}
            </option>
          </select>
          <input
            v-else
            :id="`channel-cfg-${field.key}`"
            v-model="configInputs[field.key]"
            :type="field.secret ? 'password' : field.inputType === 'number' ? 'number' : 'text'"
            autocomplete="new-password"
            class="cp-input"
            :placeholder="modalMode === 'edit' && field.secret ? '留空以保留当前加密存储的密钥' : field.placeholder"
            :data-testid="`channel-cfg-input-${field.key}`"
          />
        </div>

        <div class="cp-chip-list">
          <label class="cp-checkbox-row">
            <input v-model="form.enabled" type="checkbox" data-testid="channel-enabled-checkbox" />
            <span>启用此通知渠道</span>
          </label>
          <label v-if="isAdmin" class="cp-checkbox-row">
            <input
              v-model="form.is_system_fault_recipient"
              type="checkbox"
              data-testid="channel-system-fault-checkbox"
            />
            <span>设为系统级故障接收人（super_admin）</span>
          </label>
        </div>

        <p v-if="formError" class="cp-field-error" role="alert">{{ formError }}</p>

        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="modalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="modalBusy" data-testid="channel-submit-btn">
            {{ modalBusy ? '保存中…' : '保存渠道配置' }}
          </button>
        </div>
      </form>
    </IntegrationsModal>

    <ConfirmDangerModal
      :open="deleteTarget !== null"
      mode="remove_monitoring"
      title="删除通知渠道"
      :resource-name="deleteTarget?.name ?? ''"
      impact-summary="若此渠道正被处于待销毁倒计时的高危任务作为唯一紧急通知通道引用，后端将阻止删除以防无人值守误删。"
      :requires-reauth="false"
      :require-confirm-text="false"
      :loading="deleteBusy"
      @close="deleteTarget = null"
      @confirm="confirmDeleteChannel"
    />
  </section>
</template>
