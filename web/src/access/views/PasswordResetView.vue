<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError } from '@/api/client'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { accessApi } from '../api'
import '../access.css'
import { useRateLimitCooldown, validatePasswordStrength } from '../helpers'

const route = useRoute()
const rateLimit = useRateLimitCooldown()

const initialToken = typeof route.query.token === 'string' ? route.query.token : ''
const mode = ref<'request' | 'confirm'>(initialToken ? 'confirm' : 'request')

const email = ref('')
const requestSent = ref(false)
const token = ref(initialToken)
const newPassword = ref('')
const confirmPassword = ref('')
const submitting = ref(false)
const resetDone = ref(false)
const localError = ref<ApiError | null>(null)

const passwordCheck = computed(() => validatePasswordStrength(newPassword.value))
const passwordsMatch = computed(
  () => confirmPassword.value.length > 0 && newPassword.value === confirmPassword.value,
)

const canRequest = computed(
  () => !submitting.value && rateLimit.secondsLeft.value === 0 && email.value.trim().includes('@'),
)

const canConfirm = computed(
  () =>
    !submitting.value &&
    rateLimit.secondsLeft.value === 0 &&
    token.value.trim().length > 0 &&
    passwordCheck.value.valid &&
    passwordsMatch.value,
)

async function handleRequestReset() {
  if (!canRequest.value) return
  submitting.value = true
  localError.value = null
  try {
    await accessApi.requestPasswordReset({ email: email.value.trim() })
    requestSent.value = true
  } catch (err) {
    rateLimit.captureRateLimitError(err)
    if (err instanceof ApiError) localError.value = err
  } finally {
    submitting.value = false
  }
}

async function handleConfirmReset() {
  if (!canConfirm.value) return
  submitting.value = true
  localError.value = null
  try {
    await accessApi.confirmPasswordReset({
      token: token.value.trim(),
      new_password: newPassword.value,
    })
    resetDone.value = true
  } catch (err) {
    rateLimit.captureRateLimitError(err)
    if (err instanceof ApiError) localError.value = err
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <section class="cp-card cp-access-page" aria-label="重置密码">
    <header class="cp-access-header">
      <div class="cp-access-title-group">
        <span class="cp-badge cp-badge-primary">密码找回 · 15 分钟一次性令牌</span>
        <h1>重置登录密码</h1>
        <p class="cp-access-subtitle">
          重置成功后将立即撤销全部既有会话、事件订阅与 API 令牌。
        </p>
      </div>
    </header>

    <ErrorBanner :error="localError" @dismiss="localError = null" />

    <div
      v-if="rateLimit.secondsLeft.value > 0"
      class="cp-notice-box cp-notice-warning"
      role="status"
      aria-live="assertive"
      data-testid="reset-rate-limit-banner"
    >
      请求过于频繁（429），请在 <strong>{{ rateLimit.secondsLeft.value }}</strong> 秒后重试。
    </div>

    <div v-if="resetDone" class="cp-notice-box cp-notice-success" data-testid="reset-done-banner">
      <p style="margin: 0 0 10px;">
        <strong>✓ 密码已更新！</strong>所有历史登录设备与 API 令牌已强制失效，请使用新密码重新登录。
      </p>
      <router-link to="/login" class="cp-btn cp-btn-primary">前往登录</router-link>
    </div>

    <div class="cp-form-stack" v-else>
      <div class="cp-tabs" role="tablist">
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: mode === 'request' }"
          data-testid="reset-tab-request"
          @click="mode = 'request'"
        >
          1. 请求重置令牌
        </button>
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: mode === 'confirm' }"
          data-testid="reset-tab-confirm"
          @click="mode = 'confirm'"
        >
          2. 输入令牌设置新密码
        </button>
      </div>

      <form v-if="mode === 'request'" class="cp-form-stack" @submit.prevent="handleRequestReset" data-testid="reset-request-form">
        <div v-if="requestSent" class="cp-notice-box cp-notice-success" data-testid="reset-request-sent">
          如果该邮箱存在有效账号，系统已通过配置的通知渠道发送 15 分钟一次性重置令牌。
          <div style="margin-top: 8px;">
            <button type="button" class="cp-btn cp-btn-sm" @click="mode = 'confirm'">
              我已收到令牌，前往下一步
            </button>
          </div>
        </div>

        <div class="cp-field-group">
          <label for="rst-email">账号绑定邮箱 *</label>
          <input
            id="rst-email"
            v-model="email"
            type="email"
            class="cp-input"
            autocomplete="email"
            placeholder="user@example.com"
            required
          />
        </div>

        <DisabledActionHint
          id="rst-req-btn"
          :disabled="!canRequest"
          :reason="
            rateLimit.secondsLeft.value > 0
              ? `限流冷却中，请等待 ${rateLimit.secondsLeft.value} 秒`
              : '请输入有效的邮箱地址'
          "
        >
          <template #default="{ describedBy }">
            <button
              type="submit"
              class="cp-btn cp-btn-primary"
              style="width: 100%;"
              :disabled="!canRequest"
              :aria-describedby="describedBy"
              data-testid="reset-request-submit"
            >
              {{ submitting ? '发送中…' : '发送 15 分钟重置令牌' }}
            </button>
          </template>
        </DisabledActionHint>
      </form>

      <form v-else class="cp-form-stack" @submit.prevent="handleConfirmReset" data-testid="reset-confirm-form">
        <div class="cp-field-group">
          <label for="rst-token">15 分钟一次性重置令牌 *</label>
          <input
            id="rst-token"
            v-model="token"
            type="text"
            class="cp-input"
            autocomplete="off"
            placeholder="粘贴收到的重置令牌"
            required
          />
        </div>

        <div class="cp-field-group">
          <label for="rst-new-pw">新密码 *</label>
          <input
            id="rst-new-pw"
            v-model="newPassword"
            type="password"
            class="cp-input"
            autocomplete="new-password"
            :aria-invalid="newPassword.length > 0 && !passwordCheck.valid"
            required
          />
          <p class="cp-field-help">
            密码强度：<strong>{{ passwordCheck.label }}</strong>
            <span v-if="newPassword.length > 0 && !passwordCheck.valid" style="color: var(--cp-danger);">
              · {{ passwordCheck.errors.join('；') }}
            </span>
          </p>
        </div>

        <div class="cp-field-group">
          <label for="rst-confirm-pw">确认新密码 *</label>
          <input
            id="rst-confirm-pw"
            v-model="confirmPassword"
            type="password"
            class="cp-input"
            autocomplete="new-password"
            :aria-invalid="confirmPassword.length > 0 && !passwordsMatch"
            required
          />
          <p v-if="confirmPassword.length > 0 && !passwordsMatch" class="cp-field-error">
            两次输入的密码不一致
          </p>
        </div>

        <DisabledActionHint
          id="rst-confirm-btn"
          :disabled="!canConfirm"
          :reason="
            rateLimit.secondsLeft.value > 0
              ? `限流冷却中，请等待 ${rateLimit.secondsLeft.value} 秒`
              : '请填写重置令牌并设置符合强度的密码'
          "
        >
          <template #default="{ describedBy }">
            <button
              type="submit"
              class="cp-btn cp-btn-primary"
              style="width: 100%;"
              :disabled="!canConfirm"
              :aria-describedby="describedBy"
              data-testid="reset-confirm-submit"
            >
              {{ submitting ? '正在重置…' : '确认重置密码并失效全部旧会话' }}
            </button>
          </template>
        </DisabledActionHint>
      </form>

      <div style="text-align: right; font-size: 13px;">
        <router-link to="/login">返回登录</router-link>
      </div>
    </div>
  </section>
</template>
