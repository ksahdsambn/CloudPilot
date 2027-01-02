<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import BrandMark from '@/components/BrandMark.vue'
import CpIcon from '@/components/CpIcon.vue'
import { setAuthenticatedUser, useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { accessApi } from '../api'
import '../access.css'
import {
  copyToClipboard,
  isSafeInternalRedirect,
  isWebAuthnSupported,
  normalizeRecoveryCodeInput,
  normalizeTotpInput,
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
const showPassword = ref(false)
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
const copiedEnrollSecret = ref(false)

const webAuthnReady = computed(() => isWebAuthnSupported())
const totpQrSvg = computed(() =>
  totpSetup.value?.otpauth_uri ? buildQrSvg(totpSetup.value.otpauth_uri, 168) : null,
)

const sessionExpiredNotice = computed(() => {
  const reason = route.query.reason
  if (auth.state.sessionRevoked || reason === 'revoked') {
    return (
      auth.state.sessionRevokedReason ||
      '您的登录会话已失效或被安全策略注销，请重新登录以恢复控制台访问。'
    )
  }
  if (reason === 'expired') {
    return '您的登录会话已过期，请重新登录并完成身份验证。'
  }
  return ''
})

const canSubmitLogin = computed(
  () =>
    !submitting.value &&
    rateLimit.secondsLeft.value === 0 &&
    identifier.value.trim().length > 0 &&
    password.value.length > 0,
)

const canSubmitMfa = computed(() => {
  if (submitting.value || rateLimit.secondsLeft.value > 0) return false
  if (mfaMethod.value === 'totp') return /^\d{6}$/.test(normalizeTotpInput(mfaCode.value))
  if (mfaMethod.value === 'recovery_code') {
    return normalizeRecoveryCodeInput(mfaCode.value).length >= 6
  }
  return true
})

function clearStepErrors() {
  localError.value = null
  localNotice.value = ''
  if (auth.state.globalError) {
    auth.setGlobalError(null)
  }
}

function clearSensitiveState() {
  password.value = ''
  mfaCode.value = ''
  challengeToken.value = ''
  totpEnrollCode.value = ''
  totpSetup.value = null
}

function selectMfaMethod(method: 'totp' | 'recovery_code' | 'passkey') {
  mfaMethod.value = method
  mfaCode.value = ''
  clearStepErrors()
}

function handleTotpInput(event: Event) {
  const target = event.target as HTMLInputElement
  const normalized = normalizeTotpInput(target.value)
  mfaCode.value = normalized
  target.value = normalized
}

function handleTotpPaste(event: ClipboardEvent) {
  const pasted = event.clipboardData?.getData('text')
  if (pasted) {
    event.preventDefault()
    const normalized = normalizeTotpInput(pasted)
    mfaCode.value = normalized
    const target = event.target as HTMLInputElement | null
    if (target) target.value = normalized
  }
}

function handleRecoveryInput(event: Event) {
  const target = event.target as HTMLInputElement
  const normalized = normalizeRecoveryCodeInput(target.value)
  mfaCode.value = normalized
}

function handleRecoveryPaste(event: ClipboardEvent) {
  const pasted = event.clipboardData?.getData('text')
  if (pasted) {
    event.preventDefault()
    mfaCode.value = normalizeRecoveryCodeInput(pasted)
  }
}

function handleEnrollTotpInput(event: Event) {
  const target = event.target as HTMLInputElement
  const normalized = normalizeTotpInput(target.value)
  totpEnrollCode.value = normalized
  target.value = normalized
}

function handleEnrollTotpPaste(event: ClipboardEvent) {
  const pasted = event.clipboardData?.getData('text')
  if (pasted) {
    event.preventDefault()
    const normalized = normalizeTotpInput(pasted)
    totpEnrollCode.value = normalized
    const target = event.target as HTMLInputElement | null
    if (target) target.value = normalized
  }
}

function safeRedirectTarget(): string {
  return isSafeInternalRedirect(route.query.redirect, '/overview')
}

async function handleLoginResult(res: ApiSchemas['LoginResponse']) {
  clearStepErrors()

  if (res.status === 'authenticated' && res.user) {
    clearSensitiveState()
    setAuthenticatedUser(res.user, res.csrf_token)
    auth.announceStatus('登录成功，正在进入控制台', 'polite')
    await router.push(safeRedirectTarget())
    return
  }

  if (res.status === 'mfa_required') {
    password.value = ''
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
    password.value = ''
    if (res.user) {
      setAuthenticatedUser(res.user, res.csrf_token)
    }
    stage.value = 'mfa_enroll'
    await loadTotpEnrollment()
  }
}

async function handlePasswordLogin() {
  submitting.value = true
  clearStepErrors()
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
  clearStepErrors()
  const code =
    mfaMethod.value === 'totp'
      ? normalizeTotpInput(mfaCode.value)
      : normalizeRecoveryCodeInput(mfaCode.value)
  try {
    const res = await accessApi.verifyMfaLogin({
      mfa_challenge_token: challengeToken.value,
      method: mfaMethod.value,
      code,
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
  clearStepErrors()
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
  clearStepErrors()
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
  clearStepErrors()
  try {
    await accessApi.confirmTotp({
      setup_token: totpSetup.value.setup_token,
      code: normalizeTotpInput(totpEnrollCode.value),
    })
    clearSensitiveState()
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
  clearStepErrors()
  try {
    const opts = await accessApi.passkeyRegisterOptions()
    const credential = await runPasskeyRegistration(opts.public_key_options)
    await accessApi.passkeyRegisterVerify({
      challenge_id: opts.challenge_id,
      credential,
      label: '管理员 Passkey',
    })
    clearSensitiveState()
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

async function copyEnrollSecret() {
  if (!totpSetup.value?.secret) return
  await copyToClipboard(totpSetup.value.secret)
  copiedEnrollSecret.value = true
  setTimeout(() => {
    copiedEnrollSecret.value = false
  }, 1500)
}

onBeforeUnmount(() => {
  clearSensitiveState()
})
</script>

<template>
  <div class="cp-auth-shell">
    <section class="cp-card cp-auth-card cp-access-page" aria-label="登录控制台">
      <div class="cp-auth-brand">
        <BrandMark size="lg" />
      </div>

      <header class="cp-auth-header">
        <h1 class="cp-auth-title">登录 CloudPilot</h1>
        <p class="cp-auth-subtitle">使用账号密码或 Passkey 安全密钥进入控制台。</p>
      </header>

      <div
        v-if="sessionExpiredNotice"
        class="cp-notice-box cp-notice-warning"
        role="alert"
        data-testid="session-revoked-notice"
      >
        {{ sessionExpiredNotice }}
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

      <!-- Stage 1: Credentials -->
      <div v-if="stage === 'credentials'" class="cp-form-stack">
        <form class="cp-form-stack" data-testid="login-form" @submit.prevent="handlePasswordLogin">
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
            <div class="cp-input-with-action">
              <input
                id="login-password"
                v-model="password"
                :type="showPassword ? 'text' : 'password'"
                class="cp-input cp-input-has-toggle"
                autocomplete="current-password"
                placeholder="请输入登录密码"
                required
              />
              <button
                type="button"
                class="cp-input-toggle-btn"
                :aria-label="showPassword ? '隐藏密码' : '显示密码'"
                :aria-pressed="showPassword"
                data-testid="login-password-toggle"
                @click="showPassword = !showPassword"
              >
                <CpIcon :name="showPassword ? 'close' : 'eye'" :size="18" />
              </button>
            </div>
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
                class="cp-btn cp-btn-primary cp-auth-full-btn"
                :disabled="!canSubmitLogin"
                :aria-describedby="describedBy"
                data-testid="login-submit-btn"
              >
                {{ submitting ? '正在验证…' : '登录' }}
              </button>
            </template>
          </DisabledActionHint>
        </form>

        <div class="cp-auth-divider">
          <span>或使用无密码认证</span>
        </div>

        <DisabledActionHint
          id="passkey-login"
          :disabled="!webAuthnReady || passkeyBusy || rateLimit.secondsLeft.value > 0"
          reason="当前环境不支持 WebAuthn Passkey，或正处于限流冷却期"
        >
          <template #default="{ describedBy }">
            <button
              type="button"
              class="cp-btn cp-auth-full-btn"
              :disabled="!webAuthnReady || passkeyBusy || rateLimit.secondsLeft.value > 0"
              :aria-describedby="describedBy"
              data-testid="passkey-login-btn"
              @click="handlePasskeyLogin"
            >
              <CpIcon name="key" :size="18" />
              <span>{{ passkeyBusy ? '等待 Passkey 验证…' : '使用 Passkey 一键登录' }}</span>
            </button>
          </template>
        </DisabledActionHint>

        <div class="cp-auth-footer-links">
          <router-link to="/password-reset" class="cp-auth-link" data-testid="forgot-password-link">
            忘记密码？
          </router-link>
          <span class="cp-field-help">未开放公开注册，需通过邀请链接激活</span>
        </div>
      </div>

      <!-- Stage 2: In-place MFA Challenge -->
      <div v-else-if="stage === 'mfa_challenge'" class="cp-form-stack">
        <div class="cp-notice-box cp-notice-primary" data-testid="mfa-challenge-panel">
          账号凭据已核验，请选择二次验证方式（支持直接粘贴完整验证码）：
        </div>

        <div class="cp-segmented cp-auth-mfa-switch" role="tablist" aria-label="二次验证方式">
          <button
            v-if="allowedMfaMethods.includes('totp')"
            type="button"
            role="tab"
            :aria-selected="mfaMethod === 'totp'"
            class="cp-segmented-btn"
            :class="{ 'is-active': mfaMethod === 'totp' }"
            data-testid="mfa-tab-totp"
            @click="selectMfaMethod('totp')"
          >
            TOTP 动态码
          </button>
          <button
            v-if="allowedMfaMethods.includes('recovery_code')"
            type="button"
            role="tab"
            :aria-selected="mfaMethod === 'recovery_code'"
            class="cp-segmented-btn"
            :class="{ 'is-active': mfaMethod === 'recovery_code' }"
            data-testid="mfa-tab-recovery"
            @click="selectMfaMethod('recovery_code')"
          >
            一次性恢复码
          </button>
          <button
            v-if="allowedMfaMethods.includes('passkey')"
            type="button"
            role="tab"
            :aria-selected="mfaMethod === 'passkey'"
            class="cp-segmented-btn"
            :class="{ 'is-active': mfaMethod === 'passkey' }"
            data-testid="mfa-tab-passkey"
            @click="selectMfaMethod('passkey')"
          >
            Passkey
          </button>
        </div>

        <form class="cp-form-stack" @submit.prevent="handleMfaSubmit">
          <div v-if="mfaMethod === 'totp'" class="cp-field-group">
            <label for="mfa-totp-input">6 位 TOTP 验证码</label>
            <input
              id="mfa-totp-input"
              :value="mfaCode"
              type="text"
              inputmode="numeric"
              autocomplete="one-time-code"
              class="cp-input cp-mono"
              placeholder="000000"
              required
              @input="handleTotpInput"
              @paste="handleTotpPaste"
            />
          </div>

          <div v-else-if="mfaMethod === 'recovery_code'" class="cp-field-group">
            <label for="mfa-recovery-input">一次性恢复码（使用后立即失效）</label>
            <input
              id="mfa-recovery-input"
              :value="mfaCode"
              type="text"
              autocomplete="off"
              class="cp-input cp-mono"
              placeholder="例如：CP11-AA22"
              required
              @input="handleRecoveryInput"
              @paste="handleRecoveryPaste"
            />
          </div>

          <div v-else class="cp-notice-box">
            点击下方按钮通过已注册的 Passkey 完成二次验证。
          </div>

          <div class="cp-form-stack">
            <button
              type="submit"
              class="cp-btn cp-btn-primary cp-auth-full-btn"
              :disabled="!canSubmitMfa"
              data-testid="mfa-verify-submit-btn"
            >
              {{ submitting ? '验证中…' : '确认二次验证' }}
            </button>
            <button
              type="button"
              class="cp-btn cp-btn-ghost cp-auth-full-btn"
              @click="stage = 'credentials'; mfaCode = ''; clearStepErrors()"
            >
              返回重新登录
            </button>
          </div>
        </form>
      </div>

      <!-- Stage 3: Mandatory MFA Enrollment -->
      <div v-else class="cp-form-stack">
        <div class="cp-notice-box cp-notice-warning" data-testid="login-mfa-enroll-panel">
          <strong>强制安全策略：</strong>超级管理员必须启用 TOTP 或 Passkey 后才可访问控制台。
        </div>

        <div class="cp-segmented cp-auth-mfa-switch" role="tablist">
          <button
            type="button"
            role="tab"
            :aria-selected="enrollTab === 'totp'"
            class="cp-segmented-btn"
            :class="{ 'is-active': enrollTab === 'totp' }"
            @click="enrollTab = 'totp'; clearStepErrors()"
          >
            绑定 TOTP
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="enrollTab === 'passkey'"
            class="cp-segmented-btn"
            :class="{ 'is-active': enrollTab === 'passkey' }"
            @click="enrollTab = 'passkey'; clearStepErrors()"
          >
            注册 Passkey
          </button>
        </div>

        <div v-if="enrollTab === 'totp'" class="cp-form-stack">
          <div v-if="totpSetup" class="cp-form-stack">
            <div class="cp-auth-qr-panel">
              <div v-if="totpQrSvg" class="cp-qr-wrap" v-html="totpQrSvg" />
              <div class="cp-form-stack" style="flex: 1; min-width: 160px;">
                <span class="cp-field-help">手动录入密钥：</span>
                <code class="cp-mono" style="word-break: break-all;">{{ totpSetup.secret }}</code>
                <button type="button" class="cp-btn cp-btn-sm" @click="copyEnrollSecret">
                  {{ copiedEnrollSecret ? '已复制 ✓' : '复制密钥' }}
                </button>
              </div>
            </div>
            <form class="cp-form-stack" @submit.prevent="confirmTotpEnrollment">
              <div class="cp-field-group">
                <label for="login-enroll-totp">输入 6 位 TOTP 验证码</label>
                <input
                  id="login-enroll-totp"
                  :value="totpEnrollCode"
                  type="text"
                  inputmode="numeric"
                  autocomplete="one-time-code"
                  class="cp-input cp-mono"
                  placeholder="000000"
                  required
                  @input="handleEnrollTotpInput"
                  @paste="handleEnrollTotpPaste"
                />
              </div>
              <button
                type="submit"
                class="cp-btn cp-btn-primary cp-auth-full-btn"
                :disabled="enrollBusy || !/^\d{6}$/.test(totpEnrollCode.trim())"
              >
                {{ enrollBusy ? '绑定中…' : '完成绑定并进入控制台' }}
              </button>
            </form>
          </div>
          <div v-else class="cp-form-stack" data-testid="login-enroll-totp-fallback">
            <p class="cp-field-help" style="margin: 0;">
              {{ enrollBusy ? '正在生成 TOTP 绑定二维码…' : '暂未获取到 TOTP 绑定密钥，请点击下方按钮重试加载。' }}
            </p>
            <button
              type="button"
              class="cp-btn cp-btn-primary cp-auth-full-btn"
              :disabled="enrollBusy"
              data-testid="login-enroll-totp-retry-btn"
              @click="loadTotpEnrollment"
            >
              {{ enrollBusy ? '正在加载…' : '重新生成 TOTP 绑定二维码' }}
            </button>
          </div>
        </div>

        <div v-else-if="enrollTab === 'passkey'" class="cp-form-stack">
          <button
            type="button"
            class="cp-btn cp-btn-primary cp-auth-full-btn"
            :disabled="!webAuthnReady || enrollBusy"
            @click="confirmPasskeyEnrollment"
          >
            {{ enrollBusy ? '等待响应…' : '注册 Passkey 并进入控制台' }}
          </button>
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

.cp-input-with-action {
  position: relative;
  display: flex;
  align-items: center;
}

.cp-input-has-toggle {
  padding-right: 44px;
}

.cp-input-toggle-btn {
  position: absolute;
  right: 4px;
  width: 36px;
  height: 36px;
  border: 0;
  border-radius: 10px;
  background: transparent;
  color: var(--cp-text-muted);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}

.cp-input-toggle-btn:hover {
  background: var(--cp-surface-hover);
  color: var(--cp-text);
}

.cp-auth-divider {
  display: flex;
  align-items: center;
  gap: 10px;
  color: var(--cp-text-muted);
  font-size: 12px;
}

.cp-auth-divider::before,
.cp-auth-divider::after {
  content: '';
  flex: 1;
  height: 1px;
  background: var(--cp-border);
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

.cp-auth-mfa-switch {
  width: 100%;
}

.cp-auth-mfa-switch .cp-segmented-btn {
  flex: 1;
}

.cp-auth-qr-panel {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  align-items: center;
  padding: 12px;
  border-radius: var(--cp-radius-sm);
  background: var(--cp-surface-muted);
  border: 1px solid var(--cp-border);
}
</style>
