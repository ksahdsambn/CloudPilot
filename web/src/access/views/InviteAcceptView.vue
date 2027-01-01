<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { accessApi } from '../api'
import '../access.css'
import {
  COMMON_TIMEZONES,
  ROLE_META,
  useRateLimitCooldown,
  validatePasswordStrength,
} from '../helpers'

const route = useRoute()
const rateLimit = useRateLimitCooldown()

const initialToken = typeof route.query.token === 'string' ? route.query.token : ''
const inviteToken = ref(initialToken)
const username = ref('')
const displayName = ref('')
const password = ref('')
const confirmPassword = ref('')
const timezone = ref('Asia/Shanghai')
const submitting = ref(false)
const localError = ref<ApiError | null>(null)
const tokenInvalidOrConsumed = ref(false)
const createdUser = ref<ApiSchemas['UserProfile'] | null>(null)

const passwordCheck = computed(() => validatePasswordStrength(password.value))
const passwordsMatch = computed(
  () => confirmPassword.value.length > 0 && password.value === confirmPassword.value,
)

const canSubmit = computed(
  () =>
    !submitting.value &&
    !tokenInvalidOrConsumed.value &&
    rateLimit.secondsLeft.value === 0 &&
    inviteToken.value.trim().length > 0 &&
    username.value.trim().length >= 3 &&
    passwordCheck.value.valid &&
    passwordsMatch.value,
)

async function handleAccept() {
  if (!canSubmit.value) return
  submitting.value = true
  localError.value = null
  try {
    createdUser.value = await accessApi.acceptInvitation({
      invite_token: inviteToken.value.trim(),
      username: username.value.trim(),
      password: password.value,
      display_name: displayName.value.trim() || undefined,
      timezone: timezone.value,
    })
  } catch (err) {
    rateLimit.captureRateLimitError(err)
    if (err instanceof ApiError) {
      localError.value = err
      if (err.status === 409 || err.status === 401 || err.code === 'INVITATION_EXPIRED' || err.code === 'INVITATION_USED') {
        tokenInvalidOrConsumed.value = true
      }
    }
  } finally {
    submitting.value = false
  }
}

function handleTokenInput(val: string) {
  inviteToken.value = val
  tokenInvalidOrConsumed.value = false
}
</script>

<template>
  <section class="cp-card cp-access-page" aria-label="接受邀请注册">
    <header class="cp-access-header">
      <div class="cp-access-title-group">
        <span class="cp-badge cp-badge-primary">邀请激活 · 24 小时单次有效</span>
        <h1>接受邀请并激活账号</h1>
        <p class="cp-access-subtitle">
          邀请令牌默认 24 小时有效且单次使用后立即原子失效。
        </p>
      </div>
    </header>

    <ErrorBanner :error="localError" @dismiss="localError = null" />

    <div
      v-if="rateLimit.secondsLeft.value > 0"
      class="cp-notice-box cp-notice-warning"
      role="status"
      aria-live="assertive"
      data-testid="invite-rate-limit-banner"
    >
      请求过于频繁（429），请在 <strong>{{ rateLimit.secondsLeft.value }}</strong> 秒后重试。
    </div>

    <div v-if="tokenInvalidOrConsumed" class="cp-notice-box cp-notice-danger" data-testid="invite-consumed-notice">
      <strong>邀请令牌已消费、已撤销或已过期：</strong>为保障安全，系统禁止重复使用同一邀请令牌，请联系管理员重新生成邀请链接。
    </div>

    <div v-if="createdUser" class="cp-notice-box cp-notice-success" data-testid="invite-accepted-card">
      <p style="margin: 0 0 8px;">
        <strong>✓ 账号激活成功！</strong>
      </p>
      <p style="margin: 0 0 12px;">
        用户名：<strong>{{ createdUser.username }}</strong> · 角色：
        <span :class="ROLE_META[createdUser.role].badgeClass">{{ ROLE_META[createdUser.role].label }}</span>
      </p>
      <router-link to="/login" class="cp-btn cp-btn-primary">前往登录控制台</router-link>
    </div>

    <form v-else class="cp-form-stack" @submit.prevent="handleAccept" data-testid="invite-accept-form">
      <div class="cp-field-group">
        <label for="inv-token">一次性邀请令牌 *</label>
        <input
          id="inv-token"
          type="text"
          class="cp-input"
          :value="inviteToken"
          placeholder="粘贴 URL 中的邀请令牌"
          required
          @input="handleTokenInput(($event.target as HTMLInputElement).value)"
        />
      </div>

      <div class="cp-grid-2">
        <div class="cp-field-group">
          <label for="inv-username">设置用户名 *</label>
          <input
            id="inv-username"
            v-model="username"
            type="text"
            class="cp-input"
            autocomplete="username"
            placeholder="至少 3 位字符"
            required
          />
        </div>
        <div class="cp-field-group">
          <label for="inv-display-name">显示名称</label>
          <input
            id="inv-display-name"
            v-model="displayName"
            type="text"
            class="cp-input"
            placeholder="可选"
          />
        </div>
      </div>

      <div class="cp-field-group">
        <label for="inv-timezone">IANA 时区</label>
        <select id="inv-timezone" v-model="timezone" class="cp-select">
          <option v-for="tz in COMMON_TIMEZONES" :key="tz" :value="tz">{{ tz }}</option>
        </select>
      </div>

      <div class="cp-field-group">
        <label for="inv-password">设置登录密码 *</label>
        <input
          id="inv-password"
          v-model="password"
          type="password"
          class="cp-input"
          autocomplete="new-password"
          :aria-invalid="password.length > 0 && !passwordCheck.valid"
          required
        />
        <p class="cp-field-help">
          密码强度：<strong>{{ passwordCheck.label }}</strong>
          <span v-if="password.length > 0 && !passwordCheck.valid" style="color: var(--cp-danger);">
            · {{ passwordCheck.errors.join('；') }}
          </span>
        </p>
      </div>

      <div class="cp-field-group">
        <label for="inv-confirm">确认密码 *</label>
        <input
          id="inv-confirm"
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
        id="inv-submit"
        :disabled="!canSubmit"
        :reason="
          tokenInvalidOrConsumed
            ? '当前邀请令牌已失效或已使用，禁止重复提交'
            : rateLimit.secondsLeft.value > 0
              ? `触发限流，请等待 ${rateLimit.secondsLeft.value} 秒`
              : '请完整填写有效邀请令牌、用户名与符合强度的密码'
        "
      >
        <template #default="{ describedBy }">
          <button
            type="submit"
            class="cp-btn cp-btn-primary"
            style="width: 100%;"
            :disabled="!canSubmit"
            :aria-describedby="describedBy"
            data-testid="invite-submit-btn"
          >
            {{ submitting ? '正在激活…' : '激活账号' }}
          </button>
        </template>
      </DisabledActionHint>

      <div style="text-align: right; font-size: 13px;">
        <router-link to="/login">已有账号？返回登录</router-link>
      </div>
    </form>
  </section>
</template>
