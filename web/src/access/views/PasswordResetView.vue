<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError } from '@/api/client'
import BrandMark from '@/components/BrandMark.vue'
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
const tokenInvalidReason = ref<'expired' | 'consumed' | 'invalid' | null>(null)

const passwordCheck = computed(() => validatePasswordStrength(newPassword.value))
const passwordsMatch = computed(
  () => confirmPassword.value.length > 0 && newPassword.value === confirmPassword.value,
)
const tokenBlocked = computed(() => tokenInvalidReason.value !== null)

const canRequest = computed(
  () => !submitting.value && rateLimit.secondsLeft.value === 0 && email.value.trim().includes('@'),
)

const canConfirm = computed(
  () =>
    !submitting.value &&
    !tokenBlocked.value &&
    rateLimit.secondsLeft.value === 0 &&
    token.value.trim().length > 0 &&
    passwordCheck.value.valid &&
    passwordsMatch.value,
)

function switchMode(next: 'request' | 'confirm') {
  mode.value = next
  localError.value = null
  if (next === 'request') {
    tokenInvalidReason.value = null
  }
}

function handleTokenInput(val: string) {
  token.value = val
  tokenInvalidReason.value = null
  localError.value = null
}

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
    newPassword.value = ''
    confirmPassword.value = ''
    token.value = ''
    resetDone.value = true
  } catch (err) {
    rateLimit.captureRateLimitError(err)
    if (err instanceof ApiError) {
      localError.value = err
      if (err.code === 'TOKEN_EXPIRED' || err.status === 410) {
        tokenInvalidReason.value = 'expired'
      } else if (err.status === 409 || err.code === 'TOKEN_USED') {
        tokenInvalidReason.value = 'consumed'
      } else if (err.status === 400 || err.status === 401 || err.status === 404 || err.code === 'TOKEN_INVALID') {
        tokenInvalidReason.value = 'invalid'
      }
    }
  } finally {
    submitting.value = false
  }
}

onBeforeUnmount(() => {
  newPassword.value = ''
  confirmPassword.value = ''
  token.value = ''
})
</script>

<template>
  <div class="cp-auth-shell">
    <section class="cp-card cp-auth-card cp-access-page" aria-label="重置密码">
      <div class="cp-auth-brand">
        <BrandMark size="lg" />
      </div>

      <header class="cp-auth-header">
        <h1 class="cp-auth-title">重置登录密码</h1>
        <p class="cp-auth-subtitle">
          15 分钟一次性重置令牌；密码更新后将立即撤销全部历史会话与 API 令牌。
        </p>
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
        <p style="margin: 0 0 12px;">
          <strong>✓ 密码已更新</strong>。所有历史登录设备与 API 令牌已强制失效，请使用新密码重新登录。
        </p>
        <router-link to="/login" class="cp-btn cp-btn-primary cp-auth-full-btn">
          前往登录
        </router-link>
      </div>

      <div v-else class="cp-form-stack">
        <div class="cp-segmented cp-auth-mode-switch" role="tablist">
          <button
            type="button"
            role="tab"
            :aria-selected="mode === 'request'"
            class="cp-segmented-btn"
            :class="{ 'is-active': mode === 'request' }"
            data-testid="reset-tab-request"
            @click="switchMode('request')"
          >
            1. 请求重置令牌
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="mode === 'confirm'"
            class="cp-segmented-btn"
            :class="{ 'is-active': mode === 'confirm' }"
            data-testid="reset-tab-confirm"
            @click="switchMode('confirm')"
          >
            2. 设置新密码
          </button>
        </div>

        <form v-if="mode === 'request'" class="cp-form-stack" data-testid="reset-request-form" @submit.prevent="handleRequestReset">
          <div v-if="requestSent" class="cp-notice-box cp-notice-success" data-testid="reset-request-sent">
            如果该邮箱存在有效账号，系统已发送 15 分钟一次性重置令牌。
            <div style="margin-top: 10px;">
              <button type="button" class="cp-btn cp-btn-sm cp-auth-full-btn" @click="switchMode('confirm')">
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
                class="cp-btn cp-btn-primary cp-auth-full-btn"
                :disabled="!canRequest"
                :aria-describedby="describedBy"
                data-testid="reset-request-submit"
              >
                {{ submitting ? '发送中…' : '发送 15 分钟重置令牌' }}
              </button>
            </template>
          </DisabledActionHint>
        </form>

        <form v-else class="cp-form-stack" data-testid="reset-confirm-form" @submit.prevent="handleConfirmReset">
          <div v-if="tokenBlocked" class="cp-notice-box cp-notice-danger" data-testid="reset-token-invalid-notice">
            <p style="margin: 0 0 8px;">
              {{
                tokenInvalidReason === 'expired'
                  ? '重置令牌已超过 15 分钟有效期，请重新申请。'
                  : tokenInvalidReason === 'consumed'
                    ? '该重置令牌已被使用，不可重复提交。'
                    : '重置令牌无效，请核对后重试或重新申请令牌。'
              }}
            </p>
            <button type="button" class="cp-btn cp-btn-sm" @click="switchMode('request')">
              重新申请重置令牌
            </button>
          </div>

          <div class="cp-field-group">
            <label for="rst-token">15 分钟一次性重置令牌 *</label>
            <input
              id="rst-token"
              :value="token"
              type="text"
              class="cp-input cp-mono"
              autocomplete="off"
              placeholder="粘贴收到的重置令牌"
              required
              @input="handleTokenInput(($event.target as HTMLInputElement).value)"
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
              tokenBlocked
                ? '当前重置令牌已过期或无效，请重新申请或更换令牌'
                : rateLimit.secondsLeft.value > 0
                  ? `限流冷却中，请等待 ${rateLimit.secondsLeft.value} 秒`
                  : '请填写重置令牌并设置符合强度的密码'
            "
          >
            <template #default="{ describedBy }">
              <button
                type="submit"
                class="cp-btn cp-btn-primary cp-auth-full-btn"
                :disabled="!canConfirm"
                :aria-describedby="describedBy"
                data-testid="reset-confirm-submit"
              >
                {{ submitting ? '正在重置…' : '确认重置密码并失效全部旧会话' }}
              </button>
            </template>
          </DisabledActionHint>
        </form>

        <div class="cp-auth-footer-links">
          <span class="cp-field-help">记起密码？</span>
          <router-link to="/login" class="cp-auth-link">返回登录</router-link>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.cp-auth-shell {
  width: 100%;
  display: flex;
  justify-content: center;
}

.cp-auth-card {
  width: 100%;
  max-width: 440px;
  border-radius: var(--cp-radius, 18px);
}

.cp-auth-brand {
  display: flex;
  justify-content: center;
  margin-bottom: 4px;
}

.cp-auth-header {
  display: flex;
  flex-direction: column;
  gap: 6px;
  text-align: center;
}

.cp-auth-title {
  margin: 0;
  font-size: 24px;
  line-height: 32px;
  font-weight: 700;
  color: var(--cp-text);
}

.cp-auth-subtitle {
  margin: 0;
  font-size: 14px;
  line-height: 20px;
  color: var(--cp-text-muted);
}

.cp-auth-full-btn {
  width: 100%;
  min-height: 44px;
}

.cp-auth-mode-switch {
  width: 100%;
}

.cp-auth-mode-switch .cp-segmented-btn {
  flex: 1;
}

.cp-auth-footer-links {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 13px;
}

.cp-auth-link {
  color: var(--cp-primary);
  font-weight: 600;
  text-decoration: none;
}

.cp-auth-link:hover {
  text-decoration: underline;
}
</style>
