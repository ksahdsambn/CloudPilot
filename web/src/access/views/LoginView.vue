<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import { setAuthenticatedUser, useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { accessApi } from '../api'
import '../access.css'
import {
  copyToClipboard,
  isWebAuthnSupported,
  runPasskeyAssertion,
  runPasskeyRegistration,
  useRateLimitCooldown,
} from '../helpers'
import { buildQrSvg } from '../qr'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const rateLimit = useRateLimitCooldown()

const identifier = ref('')
const password = ref('')
const submitting = ref(false)
const passkeyBusy = ref(false)
const localError = ref<ApiError | null>(null)
const localNotice = ref('')

// MFA challenge state
const stage = ref<'credentials' | 'mfa_challenge' | 'mfa_enroll'>('credentials')
const challengeToken = ref('')
const allowedMfaMethods = ref<('totp' | 'passkey' | 'recovery_code')[]>(['totp', 'recovery_code'])
const mfaMethod = ref<'totp' | 'recovery_code' | 'passkey'>('totp')
const mfaCode = ref('')

// Mandatory MFA enrollment state (super_admin without MFA)
const enrollTab = ref<'totp' | 'passkey'>('totp')
const totpSetup = ref<ApiSchemas['TotpSetupResponse'] | null>(null)
const totpEnrollCode = ref('')
const enrollBusy = ref(false)

const webAuthnReady = computed(() => isWebAuthnSupported())
const totpQrSvg = computed(() =>
  totpSetup.value?.otpauth_uri ? buildQrSvg(totpSetup.value.otpauth_uri, 168) : null,
)

const canSubmitLogin = computed(
  () =>
    !submitting.value &&
    rateLimit.secondsLeft.value === 0 &&
    identifier.value.trim().length > 0 &&
    password.value.length > 0,
)

const canSubmitMfa = computed(() => {
  if (submitting.value || rateLimit.secondsLeft.value > 0) return false
  if (mfaMethod.value === 'totp') return /^\d{6}$/.test(mfaCode.value.trim())
  if (mfaMethod.value === 'recovery_code') return mfaCode.value.trim().length >= 6
  return true
})

function safeRedirectTarget(): string {
  const raw = typeof route.query.redirect === 'string' ? route.query.redirect : '/overview'
  if (raw.startsWith('/') && !raw.startsWith('//') && raw !== '/login') {
    return raw
  }
  return '/overview'
}

async function handleLoginResult(res: ApiSchemas['LoginResponse']) {
  if (res.status === 'authenticated' && res.user) {
    setAuthenticatedUser(res.user, res.csrf_token)
    auth.announceStatus('登录成功，正在进入控制台', 'polite')
    await router.push(safeRedirectTarget())
    return
  }

  if (res.status === 'mfa_required') {
    challengeToken.value = res.mfa_challenge_token || ''
    const methods = res.allowed_mfa_methods?.length
      ? res.allowed_mfa_methods
      : (['totp', 'recovery_code'] as ('totp' | 'passkey' | 'recovery_code')[])
    allowedMfaMethods.value = methods
    mfaMethod.value = methods[0] ?? 'totp'
    mfaCode.value = ''
    stage.value = 'mfa_challenge'
    auth.announceStatus('需要二次验证以完成登录', 'polite')
    return
  }

  if (res.status === 'mfa_enrollment_required') {
    if (res.user) {
      setAuthenticatedUser(res.user, res.csrf_token)
    }
    stage.value = 'mfa_enroll'
    await loadTotpEnrollment()
  }
}

async function handlePasswordLogin() {
  submitting.value = true
  localError.value = null
  localNotice.value = ''
  try {
    const res = await accessApi.login({
      identifier: identifier.value.trim(),
      password: password.value,
    })
    await handleLoginResult(res)
  } catch (err) {
    rateLimit.captureRateLimitError(err)
    if (err instanceof ApiError) {
      localError.value = err
    }
  } finally {
    submitting.value = false
  }
}

async function handleMfaSubmit() {
  if (mfaMethod.value === 'passkey') {
    await handlePasskeyLogin()
    return
  }
  submitting.value = true
  localError.value = null
  try {
    const res = await accessApi.verifyMfaLogin({
      mfa_challenge_token: challengeToken.value,
      method: mfaMethod.value,
      code: mfaCode.value.trim(),
    })
    await handleLoginResult(res)
  } catch (err) {
    rateLimit.captureRateLimitError(err)
    if (err instanceof ApiError) {
      localError.value = err
    }
  } finally {
    submitting.value = false
  }
}

async function handlePasskeyLogin() {
  passkeyBusy.value = true
  localError.value = null
  localNotice.value = ''
  try {
    const opts = await accessApi.passkeyLoginOptions()
    const credential = await runPasskeyAssertion(opts.public_key_options)
    const res = await accessApi.passkeyLoginVerify({
      challenge_id: opts.challenge_id,
      credential,
    })
    await handleLoginResult(res)
  } catch (err) {
    rateLimit.captureRateLimitError(err)
    if (err instanceof ApiError) {
      localError.value = err
    } else if (err instanceof Error) {
      localNotice.value = err.message
    }
  } finally {
    passkeyBusy.value = false
  }
}

async function loadTotpEnrollment() {
  enrollBusy.value = true
  try {
    totpSetup.value = await accessApi.setupTotp()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    enrollBusy.value = false
  }
}

async function confirmTotpEnrollment() {
  if (!totpSetup.value) return
  enrollBusy.value = true
  localError.value = null
  try {
    await accessApi.confirmTotp({
      setup_token: totpSetup.value.setup_token,
      code: totpEnrollCode.value.trim(),
    })
    if (auth.state.user) {
      setAuthenticatedUser({ ...auth.state.user, totp_enabled: true })
    }
    await router.push(safeRedirectTarget())
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    enrollBusy.value = false
  }
}

async function confirmPasskeyEnrollment() {
  enrollBusy.value = true
  localError.value = null
  try {
    const opts = await accessApi.passkeyRegisterOptions()
    const credential = await runPasskeyRegistration(opts.public_key_options)
    await accessApi.passkeyRegisterVerify({
      challenge_id: opts.challenge_id,
      credential,
      label: '管理员 Passkey',
    })
    if (auth.state.user) {
      setAuthenticatedUser({
        ...auth.state.user,
        passkey_count: auth.state.user.passkey_count + 1,
      })
    }
    await router.push(safeRedirectTarget())
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
    else if (err instanceof Error) localNotice.value = err.message
  } finally {
    enrollBusy.value = false
  }
}
</script>

<template>
  <section class="cp-card cp-access-page" aria-label="登录控制台">
    <header class="cp-access-header">
      <div class="cp-access-title-group">
        <span class="cp-badge cp-badge-primary">CloudPilot 访问认证</span>
        <h1>登录 CloudPilot 控制台</h1>
        <p class="cp-access-subtitle">支持密码、Passkey 无密码与 TOTP / 一次性恢复码二次验证。</p>
      </div>
    </header>

    <div
      v-if="auth.state.sessionRevoked || route.query.reason === 'revoked'"
      class="cp-notice-box cp-notice-warning"
      role="alert"
      data-testid="session-revoked-notice"
    >
      {{ auth.state.sessionRevokedReason || '您的登录会话已失效或被强制注销，请重新登录。' }}
    </div>

    <ErrorBanner :error="localError" @dismiss="localError = null" />

    <div
      v-if="rateLimit.secondsLeft.value > 0"
      class="cp-notice-box cp-notice-warning"
      role="status"
      aria-live="assertive"
      data-testid="login-rate-limit-banner"
    >
      登录尝试过于频繁（429），请在 <strong>{{ rateLimit.secondsLeft.value }}</strong> 秒后重试。
    </div>

    <div v-if="localNotice" class="cp-notice-box cp-notice-danger" role="alert">
      {{ localNotice }}
    </div>

    <div class="cp-form-stack" v-if="stage === 'credentials'">
      <form class="cp-form-stack" @submit.prevent="handlePasswordLogin" data-testid="login-form">
        <div class="cp-field-group">
          <label for="login-identifier">用户名或邮箱</label>
          <input
            id="login-identifier"
            v-model="identifier"
            type="text"
            class="cp-input"
            autocomplete="username"
            placeholder="请输入用户名或邮箱"
            required
          />
        </div>

        <div class="cp-field-group">
          <label for="login-password">密码</label>
          <input
            id="login-password"
            v-model="password"
            type="password"
            class="cp-input"
            autocomplete="current-password"
            placeholder="请输入登录密码"
            required
          />
        </div>

        <DisabledActionHint
          id="login-submit"
          :disabled="!canSubmitLogin"
          :reason="
            rateLimit.secondsLeft.value > 0
              ? `登录限流冷却中，请等待 ${rateLimit.secondsLeft.value} 秒`
              : '请输入用户名/邮箱与密码'
          "
        >
          <template #default="{ describedBy }">
            <button
              type="submit"
              class="cp-btn cp-btn-primary"
              style="width: 100%;"
              :disabled="!canSubmitLogin"
              :aria-describedby="describedBy"
              data-testid="login-submit-btn"
            >
              {{ submitting ? '正在验证…' : '登录' }}
            </button>
          </template>
        </DisabledActionHint>
      </form>

      <div style="border-top: 1px solid var(--cp-border); padding-top: 12px;" class="cp-form-stack">
        <DisabledActionHint
          id="passkey-login"
          :disabled="!webAuthnReady || passkeyBusy || rateLimit.secondsLeft.value > 0"
          reason="当前环境不支持 WebAuthn Passkey，或正处于限流冷却期"
        >
          <template #default="{ describedBy }">
            <button
              type="button"
              class="cp-btn"
              style="width: 100%;"
              :disabled="!webAuthnReady || passkeyBusy || rateLimit.secondsLeft.value > 0"
              :aria-describedby="describedBy"
              data-testid="passkey-login-btn"
              @click="handlePasskeyLogin"
            >
              {{ passkeyBusy ? '等待 Passkey 验证…' : '使用 Passkey 一键登录' }}
            </button>
          </template>
        </DisabledActionHint>

        <div class="cp-access-header" style="align-items: center; font-size: 13px;">
          <router-link to="/password-reset" data-testid="forgot-password-link">忘记密码？</router-link>
          <span class="cp-field-help">未开放公开注册，需通过管理员邀请链接注册</span>
        </div>
      </div>
    </div>

    <div class="cp-form-stack" v-else-if="stage === 'mfa_challenge'">
      <div class="cp-notice-box cp-notice-primary" data-testid="mfa-challenge-panel">
        账号凭据已核验，请选择并完成多因素二次验证：
      </div>

      <div class="cp-tabs" role="tablist">
        <button
          v-if="allowedMfaMethods.includes('totp')"
          type="button"
          class="cp-tab-btn"
          :class="{ active: mfaMethod === 'totp' }"
          data-testid="mfa-tab-totp"
          @click="mfaMethod = 'totp'; mfaCode = ''; localError = null; localNotice = ''"
        >
          TOTP 动态码
        </button>
        <button
          v-if="allowedMfaMethods.includes('recovery_code')"
          type="button"
          class="cp-tab-btn"
          :class="{ active: mfaMethod === 'recovery_code' }"
          data-testid="mfa-tab-recovery"
          @click="mfaMethod = 'recovery_code'; mfaCode = ''; localError = null; localNotice = ''"
        >
          一次性恢复码
        </button>
        <button
          v-if="allowedMfaMethods.includes('passkey')"
          type="button"
          class="cp-tab-btn"
          :class="{ active: mfaMethod === 'passkey' }"
          data-testid="mfa-tab-passkey"
          @click="mfaMethod = 'passkey'; localError = null; localNotice = ''"
        >
          Passkey 验证
        </button>
      </div>

      <form class="cp-form-stack" @submit.prevent="handleMfaSubmit">
        <div v-if="mfaMethod === 'totp'" class="cp-field-group">
          <label for="mfa-totp-input">6 位 TOTP 验证码</label>
          <input
            id="mfa-totp-input"
            v-model="mfaCode"
            type="text"
            inputmode="numeric"
            maxlength="6"
            class="cp-input"
            placeholder="000000"
            required
          />
        </div>

        <div v-else-if="mfaMethod === 'recovery_code'" class="cp-field-group">
          <label for="mfa-recovery-input">一次性恢复码（使用后立即失效）</label>
          <input
            id="mfa-recovery-input"
            v-model="mfaCode"
            type="text"
            class="cp-input"
            placeholder="例如：CP11-AA22"
            required
          />
        </div>

        <div v-else class="cp-notice-box">
          点击下方按钮通过已注册的 Passkey 完成二次验证。
        </div>

        <div class="cp-access-actions">
          <button
            type="button"
            class="cp-btn"
            @click="stage = 'credentials'; mfaCode = ''"
          >
            返回重新登录
          </button>
          <button
            type="submit"
            class="cp-btn cp-btn-primary"
            :disabled="!canSubmitMfa"
            data-testid="mfa-verify-submit-btn"
          >
            {{ submitting ? '验证中…' : '确认二次验证' }}
          </button>
        </div>
      </form>
    </div>

    <div class="cp-form-stack" v-else>
      <div class="cp-notice-box cp-notice-warning" data-testid="login-mfa-enroll-panel">
        <strong>强制安全策略：</strong>超级管理员必须启用 TOTP 或 Passkey 后才可访问控制台。
      </div>

      <div class="cp-tabs">
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: enrollTab === 'totp' }"
          @click="enrollTab = 'totp'; localError = null; localNotice = ''"
        >
          绑定 TOTP
        </button>
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: enrollTab === 'passkey' }"
          @click="enrollTab = 'passkey'; localError = null; localNotice = ''"
        >
          注册 Passkey
        </button>
      </div>

      <div v-if="enrollTab === 'totp' && totpSetup" class="cp-form-stack">
        <div style="display: flex; gap: 12px; align-items: center; flex-wrap: wrap;">
          <div v-if="totpQrSvg" class="cp-qr-wrap" v-html="totpQrSvg" />
          <div class="cp-form-stack" style="flex: 1;">
            <code>{{ totpSetup.secret }}</code>
            <button type="button" class="cp-btn cp-btn-sm" @click="copyToClipboard(totpSetup.secret)">
              复制密钥
            </button>
          </div>
        </div>
        <form class="cp-form-stack" @submit.prevent="confirmTotpEnrollment">
          <div class="cp-field-group">
            <label for="login-enroll-totp">输入 6 位 TOTP 验证码</label>
            <input
              id="login-enroll-totp"
              v-model="totpEnrollCode"
              type="text"
              maxlength="6"
              inputmode="numeric"
              class="cp-input"
              required
            />
          </div>
          <button
            type="submit"
            class="cp-btn cp-btn-primary"
            :disabled="enrollBusy || !/^\d{6}$/.test(totpEnrollCode.trim())"
          >
            {{ enrollBusy ? '绑定中…' : '完成绑定并进入控制台' }}
          </button>
        </form>
      </div>

      <div v-else-if="enrollTab === 'passkey'" class="cp-form-stack">
        <button
          type="button"
          class="cp-btn cp-btn-primary"
          :disabled="!webAuthnReady || enrollBusy"
          @click="confirmPasskeyEnrollment"
        >
          {{ enrollBusy ? '等待响应…' : '注册 Passkey 并进入控制台' }}
        </button>
      </div>
    </div>
  </section>
</template>
