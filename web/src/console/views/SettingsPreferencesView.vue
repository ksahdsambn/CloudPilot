<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { setAuthenticatedUser, useAuthStore } from '@/shell/authStore'
import { ROLE_LABELS } from '@/shell/nav'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { consoleApi } from '../api'
import '../console.css'
import {
  COMMON_TIMEZONES,
  SUPPORTED_LOCALES,
  formatDateTime,
  isValidIanaTimezone,
} from '../helpers'

const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const currentRole = computed(() => auth.role.value)

const loading = ref(true)
const savingPrefs = ref(false)
const savingPassword = ref(false)
const localError = ref<ApiError | null>(null)
const validationError = ref('')
const notice = ref('')

const profile = ref<ApiSchemas['UserProfile'] | null>(auth.state.user)
const displayName = ref(auth.state.user?.display_name ?? '')
const selectedTimezone = ref(auth.state.user?.timezone ?? 'Asia/Shanghai')
const customTimezone = ref('')
const locale = ref<'zh-CN' | 'en-US'>(
  auth.state.user?.locale === 'en-US' ? 'en-US' : 'zh-CN',
)

// Password form
const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')

const effectiveTimezone = computed(() =>
  selectedTimezone.value === '__custom__' ? customTimezone.value.trim() : selectedTimezone.value,
)

function syncFromProfile(user: ApiSchemas['UserProfile']) {
  profile.value = user
  displayName.value = user.display_name ?? ''
  if (COMMON_TIMEZONES.includes(user.timezone)) {
    selectedTimezone.value = user.timezone
    customTimezone.value = ''
  } else {
    selectedTimezone.value = '__custom__'
    customTimezone.value = user.timezone
  }
  locale.value = user.locale === 'en-US' ? 'en-US' : 'zh-CN'
}

async function loadProfile() {
  loading.value = true
  localError.value = null
  try {
    const me = await consoleApi.getMe()
    setAuthenticatedUser(me)
    syncFromProfile(me)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function savePreferences() {
  validationError.value = ''
  notice.value = ''
  const tz = effectiveTimezone.value
  if (!isValidIanaTimezone(tz)) {
    validationError.value = `「${tz || '空'}」不是有效的 IANA 时区标识（例如 Asia/Shanghai 或 UTC）。`
    return
  }

  savingPrefs.value = true
  localError.value = null
  try {
    const updated = await consoleApi.updatePreferences({
      display_name: displayName.value.trim() || undefined,
      timezone: tz,
      locale: locale.value,
    })
    setAuthenticatedUser(updated)
    syncFromProfile(updated)
    notice.value = '个人资料与偏好设置已保存。'
    auth.announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    savingPrefs.value = false
  }
}

async function submitPasswordChange() {
  validationError.value = ''
  notice.value = ''
  if (newPassword.value.length < 12) {
    validationError.value = '新密码长度至少需要 12 位字符。'
    return
  }
  if (newPassword.value !== confirmPassword.value) {
    validationError.value = '两次输入的新密码不一致。'
    return
  }

  savingPassword.value = true
  localError.value = null
  try {
    await consoleApi.changePassword({
      current_password: currentPassword.value,
      new_password: newPassword.value,
    })
    currentPassword.value = ''
    newPassword.value = ''
    confirmPassword.value = ''
    notice.value = '登录密码已更新，其余设备会话与旧 API 令牌已按安全策略失效。'
    auth.announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    savingPassword.value = false
  }
}

onMounted(() => {
  void loadProfile()
})
</script>

<template>
  <section class="cp-console-page" data-testid="settings-preferences-page">
    <header class="cp-console-header">
      <div class="cp-console-title-group">
        <span class="cp-badge cp-badge-primary">
          {{ currentRole ? ROLE_LABELS[currentRole] : '个人账户' }}
        </span>
        <h1>个人资料与偏好</h1>
        <p class="cp-console-subtitle">
          管理您的显示名称、IANA 时区、界面语言、登录密码与个人通知偏好入口。
        </p>
      </div>
    </header>

    <nav class="cp-tabs" aria-label="系统与个人设置导航">
      <router-link class="cp-tab-btn active" to="/settings">个人资料与偏好</router-link>
      <router-link class="cp-tab-btn" to="/settings/quotas">我的配额</router-link>
      <router-link class="cp-tab-btn" to="/settings/security">多因素与会话</router-link>
      <router-link class="cp-tab-btn" to="/settings/tokens">API 令牌</router-link>
      <router-link v-if="isSuperAdmin" class="cp-tab-btn" to="/settings/backups">加密备份与恢复</router-link>
      <router-link class="cp-tab-btn" to="/settings/system">系统信息与健康</router-link>
    </nav>

    <ErrorBanner
      :error="localError"
      :allow-retry="true"
      @retry="loadProfile"
      @dismiss="localError = null"
    />

    <div v-if="validationError" class="cp-notice-box cp-notice-danger" role="alert" data-testid="prefs-validation-error">
      {{ validationError }}
    </div>

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="prefs-notice">
      {{ notice }}
    </div>

    <div class="cp-grid-2">
      <section class="cp-card" aria-label="个人资料与界面偏好">
        <h2 style="margin: 0 0 12px; font-size: 16px">基本资料与时区偏好</h2>
        <div v-if="profile" class="cp-notice-box" style="margin-bottom: 12px">
          <div class="cp-mobile-card-row">
            <span>用户名 / 邮箱</span>
            <strong>{{ profile.username }} ({{ profile.email }})</strong>
          </div>
          <div class="cp-mobile-card-row">
            <span>角色与 MFA</span>
            <span>
              {{ ROLE_LABELS[profile.role] }} · TOTP {{ profile.totp_enabled ? '已启用' : '未启用' }} · Passkey {{ profile.passkey_count }} 个
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span>注册时间</span>
            <span>{{ formatDateTime(profile.created_at, effectiveTimezone) }}</span>
          </div>
        </div>

        <form class="cp-form-stack" data-testid="prefs-form" @submit.prevent="savePreferences">
          <div class="cp-field-group">
            <label for="pref-display-name">显示名称</label>
            <input
              id="pref-display-name"
              v-model="displayName"
              type="text"
              class="cp-input-inline"
              maxlength="128"
              placeholder="输入显示名称"
              data-testid="pref-display-name-input"
            />
          </div>

          <div class="cp-field-group">
            <label for="pref-timezone">IANA 时区</label>
            <select
              id="pref-timezone"
              v-model="selectedTimezone"
              class="cp-input-inline"
              data-testid="pref-timezone-select"
            >
              <option v-for="tz in COMMON_TIMEZONES" :key="tz" :value="tz">{{ tz }}</option>
              <option value="__custom__">自定义 IANA 时区…</option>
            </select>
          </div>

          <div v-if="selectedTimezone === '__custom__'" class="cp-field-group">
            <label for="pref-custom-timezone">自定义 IANA 时区标识</label>
            <input
              id="pref-custom-timezone"
              v-model="customTimezone"
              type="text"
              class="cp-input-inline"
              placeholder="例如 Europe/Paris"
              data-testid="pref-custom-timezone-input"
            />
          </div>

          <div class="cp-field-group">
            <label for="pref-locale">界面语言</label>
            <select
              id="pref-locale"
              v-model="locale"
              class="cp-input-inline"
              data-testid="pref-locale-select"
            >
              <option v-for="loc in SUPPORTED_LOCALES" :key="loc.value" :value="loc.value">
                {{ loc.label }}
              </option>
            </select>
          </div>

          <div class="cp-row-actions">
            <button
              type="submit"
              class="cp-btn cp-btn-primary"
              :disabled="savingPrefs || loading"
              data-testid="pref-save-btn"
            >
              {{ savingPrefs ? '保存中…' : '保存偏好设置' }}
            </button>
          </div>
        </form>
      </section>

      <div class="cp-form-stack">
        <section class="cp-card" aria-label="修改本人登录密码">
          <h2 style="margin: 0 0 8px; font-size: 16px">修改本人登录密码</h2>
          <p class="cp-field-help" style="margin-bottom: 12px">
            修改密码后，除当前会话外的所有其他登录会话与旧版密码派生状态将立即失效。
          </p>
          <form class="cp-form-stack" data-testid="password-form" @submit.prevent="submitPasswordChange">
            <div class="cp-field-group">
              <label for="pw-current">当前密码</label>
              <input
                id="pw-current"
                v-model="currentPassword"
                type="password"
                autocomplete="current-password"
                class="cp-input-inline"
                required
                data-testid="pw-current-input"
              />
            </div>
            <div class="cp-field-group">
              <label for="pw-new">新密码（至少 12 位）</label>
              <input
                id="pw-new"
                v-model="newPassword"
                type="password"
                autocomplete="new-password"
                class="cp-input-inline"
                minlength="12"
                maxlength="128"
                required
                data-testid="pw-new-input"
              />
            </div>
            <div class="cp-field-group">
              <label for="pw-confirm">确认新密码</label>
              <input
                id="pw-confirm"
                v-model="confirmPassword"
                type="password"
                autocomplete="new-password"
                class="cp-input-inline"
                minlength="12"
                maxlength="128"
                required
                data-testid="pw-confirm-input"
              />
            </div>
            <div class="cp-row-actions">
              <button
                type="submit"
                class="cp-btn cp-btn-primary"
                :disabled="savingPassword"
                data-testid="pw-submit-btn"
              >
                {{ savingPassword ? '提交中…' : '更新登录密码' }}
              </button>
            </div>
          </form>
        </section>

        <section class="cp-card" aria-label="告警与安全快捷入口">
          <h2 style="margin: 0 0 8px; font-size: 16px">告警订阅与个人安全快捷入口</h2>
          <p class="cp-field-help" style="margin-bottom: 10px">
            自定义通知渠道、免打扰时段、每日摘要及多因素认证（TOTP / Passkey）：
          </p>
          <div class="cp-row-actions">
            <router-link class="cp-btn cp-btn-sm" to="/notifications/rules">告警订阅与免打扰</router-link>
            <router-link class="cp-btn cp-btn-sm" to="/notifications/digest">每日摘要配置</router-link>
            <router-link class="cp-btn cp-btn-sm" to="/settings/security">MFA 与登录设备</router-link>
            <router-link class="cp-btn cp-btn-sm" to="/settings/tokens">API 令牌管理</router-link>
          </div>
        </section>
      </div>
    </div>
  </section>
</template>
