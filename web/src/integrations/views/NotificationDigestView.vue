<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { announceStatus, useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import NotificationsNavTabs from '../components/NotificationsNavTabs.vue'
import { integrationsApi } from '../api'
import '../integrations.css'
import { COMMON_TIMEZONES, NOTIFICATION_CHANNEL_META } from '../helpers'

const auth = useAuthStore()
const canWrite = computed(() => !auth.isReadonly.value)

const loading = ref(true)
const saving = ref(false)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const formError = ref('')

const channels = ref<ApiSchemas['NotificationChannel'][]>([])
const form = reactive<ApiSchemas['NotificationDigestConfig']>({
  enabled: false,
  send_time_local: '09:00',
  timezone: auth.state.user?.timezone || 'Asia/Shanghai',
  channel_ids: [],
})

async function loadDigest() {
  loading.value = true
  localError.value = null
  try {
    const [cfg, chRes] = await Promise.all([
      integrationsApi.getDigestConfig(),
      integrationsApi.listNotificationChannels({ limit: 100 }),
    ])
    form.enabled = cfg.enabled
    form.send_time_local = cfg.send_time_local || '09:00'
    form.timezone = cfg.timezone || auth.state.user?.timezone || 'Asia/Shanghai'
    form.channel_ids = [...cfg.channel_ids]
    channels.value = chRes.items
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function handleSaveDigest() {
  if (!canWrite.value || saving.value) return
  formError.value = ''
  if (!/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(form.send_time_local)) {
    formError.value = '发送时间格式必须为 HH:MM（00:00 ~ 23:59）'
    return
  }
  if (form.enabled && form.channel_ids.length === 0) {
    formError.value = '启用每日摘要时请至少选择一个接收渠道'
    return
  }

  saving.value = true
  localError.value = null
  try {
    const saved = await integrationsApi.updateDigestConfig({
      enabled: form.enabled,
      send_time_local: form.send_time_local,
      timezone: form.timezone,
      channel_ids: [...form.channel_ids],
    })
    form.enabled = saved.enabled
    form.send_time_local = saved.send_time_local
    form.timezone = saved.timezone
    form.channel_ids = [...saved.channel_ids]
    notice.value = saved.enabled
      ? `已保存每日摘要配置：每日 ${saved.send_time_local} (${saved.timezone}) 推送。`
      : '已停用每日摘要推送。'
    announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    saving.value = false
  }
}

onMounted(() => {
  void loadDigest()
})
</script>

<template>
  <section class="cp-int-page" data-testid="notifications-digest-view">
    <header class="cp-int-header">
      <div class="cp-int-title-group">
        <DataFreshnessBadge :updated-at="updatedAt" label="配置刷新" />
        <h1>每日摘要（日报）配置</h1>
        <p class="cp-int-subtitle">
          启停每日运行与流量/费用摘要推送，设定本地发送时间、IANA 时区与接收渠道。
        </p>
      </div>
      <div class="cp-int-actions">
        <button type="button" class="cp-btn" :disabled="loading" @click="loadDigest">↻ 刷新</button>
      </div>
    </header>

    <NotificationsNavTabs />

    <ErrorBanner :error="localError" allow-retry @dismiss="localError = null" @retry="loadDigest" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="digest-notice">
      {{ notice }}
    </div>

    <div v-if="loading" class="cp-card" aria-busy="true">
      <div class="cp-skeleton-line" style="width: 40%; margin-bottom: 10px" />
      <div class="cp-skeleton-line" style="width: 75%" />
    </div>

    <form v-else class="cp-card cp-form-stack" @submit.prevent="handleSaveDigest">
      <label class="cp-checkbox-row">
        <input
          v-model="form.enabled"
          type="checkbox"
          :disabled="!canWrite"
          data-testid="digest-enabled-checkbox"
        />
        <span>启用每日运行与告警摘要推送</span>
      </label>

      <div class="cp-grid-2">
        <div class="cp-field-group">
          <label for="digest-send-time">每日发送本地时间 (HH:MM)</label>
          <input
            id="digest-send-time"
            v-model="form.send_time_local"
            class="cp-input"
            :disabled="!canWrite"
            placeholder="09:00"
            data-testid="digest-time-input"
          />
        </div>
        <div class="cp-field-group">
          <label for="digest-timezone">本地时区 (IANA)</label>
          <select
            id="digest-timezone"
            v-model="form.timezone"
            class="cp-select"
            :disabled="!canWrite"
            data-testid="digest-timezone-select"
          >
            <option v-for="tz in COMMON_TIMEZONES" :key="tz" :value="tz">{{ tz }}</option>
          </select>
        </div>
      </div>

      <div class="cp-field-group">
        <label>接收日报的通知渠道</label>
        <div v-if="channels.length === 0" class="cp-notice-box">
          暂无可用通知渠道，请先前往「通知渠道配置」添加渠道。
        </div>
        <div v-else class="cp-checkbox-grid">
          <label v-for="ch in channels" :key="ch.id" class="cp-checkbox-row">
            <input
              v-model="form.channel_ids"
              type="checkbox"
              :value="ch.id"
              :disabled="!canWrite"
              :data-testid="`digest-channel-${ch.id}`"
            />
            <span>{{ ch.name }} ({{ NOTIFICATION_CHANNEL_META[ch.kind]?.shortLabel ?? ch.kind }})</span>
          </label>
        </div>
      </div>

      <p v-if="formError" class="cp-field-error" role="alert">{{ formError }}</p>

      <div class="cp-row-actions">
        <DisabledActionHint
          id="save-digest-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, title, disabled }">
            <button
              type="submit"
              class="cp-btn cp-btn-primary"
              data-testid="digest-save-btn"
              :disabled="disabled || saving"
              :aria-describedby="describedBy"
              :title="title"
            >
              {{ saving ? '保存中…' : '保存每日摘要配置' }}
            </button>
          </template>
        </DisabledActionHint>
      </div>
    </form>
  </section>
</template>
