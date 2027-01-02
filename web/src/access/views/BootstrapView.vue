<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import { refreshSession, setAuthenticatedUser, useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { accessApi } from '../api'
import '../access.css'
import {
  COMMON_TIMEZONES,
  copyToClipboard,
  formatUtcDateTime,
  isWebAuthnSupported,
  runPasskeyRegistration,
  useRateLimitCooldown,
  validatePasswordStrength,
} from '../helpers'
import { buildQrSvg } from '../qr'

const router = useRouter()
const auth = useAuthStore()
const rateLimit = useRateLimitCooldown()

const statusLoading = ref(true)
const bootstrapStatus = ref<ApiSchemas['BootstrapStatus'] | null>(null)
const localError = ref<ApiError | null>(null)
const formValidationError = ref('')

// Step 1: Create first super_admin
const bootstrapToken = ref('')
const username = ref('')
const email = ref('')
const displayName = ref('')
const password = ref('')
const confirmPassword = ref('')
const timezone = ref('Asia/Shanghai')
const submitting = ref(false)

// Step 2: Mandatory MFA enrollment
const step = ref<'admin' | 'mfa' | 'done'>('admin')
const mfaTab = ref<'totp' | 'passkey'>('totp')
const totpSetup = ref<ApiSchemas['TotpSetupResponse'] | null>(null)
const totpCode = ref('')
const totpBusy = ref(false)
const passkeyLabel = ref('主控管理员 Passkey')
const passkeyBusy = ref(false)
const mfaEnrolled = ref(false)
const recoveryCodes = ref<string[]>([])
const recoveryBusy = ref(false)
const copiedSecret = ref(false)

const passwordCheck = computed(() => validatePasswordStrength(password.value))
const passwordsMatch = computed(
  () => confirmPassword.value.length > 0 && password.value === confirmPassword.value,
)
const totpQrSvg = computed(() =>
  totpSetup.value?.otpauth_uri ? buildQrSvg(totpSetup.value.otpauth_uri, 176) : null,
)
const webAuthnReady = computed(() => isWebAuthnSupported())

const canSubmitAdmin = computed(() => {
  if (submitting.value || rateLimit.secondsLeft.value > 0) return false
  return (
    bootstrapToken.value.trim().length > 0 &&
    username.value.trim().length >= 3 &&
    email.value.trim().includes('@') &&
    passwordCheck.value.valid &&
    passwordsMatch.value
  )
})

async function loadStatus() {
  statusLoading.value = true
  localError.value = null
  try {
    bootstrapStatus.value = await accessApi.getBootstrapStatus()
  } catch (err) {
    if (err instanceof ApiError) {
      localError.value = err
    }
  } finally {
    statusLoading.value = false
  }
}

async function handleBootstrapSubmit() {
  formValidationError.value = ''
  if (!passwordCheck.value.valid) {
    formValidationError.value = passwordCheck.value.errors.join('；')
    return
  }
  if (!passwordsMatch.value) {
    formValidationError.value = '两次输入的密码不一致'
    return
  }

  submitting.value = true
  localError.value = null
  try {
    const res = await accessApi.bootstrapAdmin({
      bootstrap_token: bootstrapToken.value.trim(),
      username: username.value.trim(),
      email: email.value.trim(),
      password: password.value,
      display_name: displayName.value.trim() || undefined,
      timezone: timezone.value,
    })
    setAuthenticatedUser(res.user, res.csrf_token)
    auth.announceStatus('首位超级管理员创建成功，请完成强制多因素认证绑定', 'polite')
    if (res.requires_mfa_setup) {
      step.value = 'mfa'
      await initTotpSetup()
    } else {
      step.value = 'done'
    }
  } catch (err) {
    rateLimit.captureRateLimitError(err)
    if (err instanceof ApiError) {
      localError.value = err
    }
  } finally {
    submitting.value = false
  }
}

async function initTotpSetup() {
  totpBusy.value = true
  localError.value = null
  try {
    totpSetup.value = await accessApi.setupTotp()
  } catch (err) {
    if (err instanceof ApiError) {
      localError.value = err
    }
  } finally {
    totpBusy.value = false
  }
}

async function handleConfirmTotp() {
  if (!totpSetup.value) return
  totpBusy.value = true
  localError.value = null
  try {
    await accessApi.confirmTotp({
      setup_token: totpSetup.value.setup_token,
      code: totpCode.value.trim(),
    })
    if (auth.state.user) {
      setAuthenticatedUser({ ...auth.state.user, totp_enabled: true })
    }
    mfaEnrolled.value = true
    step.value = 'done'
    auth.announceStatus('TOTP 认证器绑定成功', 'polite')
  } catch (err) {
    rateLimit.captureRateLimitError(err)
    if (err instanceof ApiError) {
      localError.value = err
    }
  } finally {
    totpBusy.value = false
  }
}

async function handleRegisterPasskey() {
  passkeyBusy.value = true
  localError.value = null
  try {
    const opts = await accessApi.passkeyRegisterOptions()
    const credential = await runPasskeyRegistration(opts.public_key_options)
    await accessApi.passkeyRegisterVerify({
      challenge_id: opts.challenge_id,
      credential,
      label: passkeyLabel.value.trim() || '主控 Passkey',
    })
    if (auth.state.user) {
      setAuthenticatedUser({
        ...auth.state.user,
        passkey_count: auth.state.user.passkey_count + 1,
      })
    }
    mfaEnrolled.value = true
    step.value = 'done'
    auth.announceStatus('Passkey 注册成功', 'polite')
  } catch (err) {
    if (err instanceof ApiError) {
      localError.value = err
    } else if (err instanceof Error) {
      formValidationError.value = err.message
    }
  } finally {
    passkeyBusy.value = false
  }
}

async function handleGenerateRecoveryCodes() {
  recoveryBusy.value = true
  localError.value = null
  try {
    const res = await accessApi.regenerateRecoveryCodes()
    recoveryCodes.value = res.codes
  } catch (err) {
    if (err instanceof ApiError) {
      localError.value = err
    }
  } finally {
    recoveryBusy.value = false
  }
}

async function copySecret() {
  if (!totpSetup.value?.secret) return
  await copyToClipboard(totpSetup.value.secret)
  copiedSecret.value = true
  setTimeout(() => {
    copiedSecret.value = false
  }, 2000)
}

async function finishBootstrap() {
  await refreshSession(true)
  router.push('/overview')
}

onMounted(() => {
  void loadStatus()
})
</script>

<template>
  <section class="cp-card cp-access-page" aria-label="首次初始化引导">
    <header class="cp-access-header">
      <div class="cp-access-title-group">
        <span class="cp-badge cp-badge-primary">系统初始化 · Bootstrap</span>
        <h1>CloudPilot 首次初始化引导</h1>
        <p class="cp-access-subtitle">
          原子创建首位超级管理员，完成后入口立即关闭并强制绑定 TOTP 或 Passkey。
        </p>
      </div>
    </header>

    <ErrorBanner :error="localError" @dismiss="localError = null" />

    <div
      v-if="rateLimit.secondsLeft.value > 0"
      class="cp-notice-box cp-notice-warning"
      role="status"
      aria-live="assertive"
      data-testid="rate-limit-banner"
    >
      请求触发限流保护（429），请在 <strong>{{ rateLimit.secondsLeft.value }}</strong> 秒后重试。
    </div>

    <div v-if="statusLoading" class="cp-form-stack" role="status" aria-label="正在检测系统初始化状态">
      <div class="cp-skeleton-line" style="width: 60%" />
      <div class="cp-skeleton-line" style="width: 85%" />
      <div class="cp-skeleton-line" style="width: 45%" />
    </div>

    <div
      v-else-if="bootstrapStatus?.bootstrapped && step === 'admin'"
      class="cp-notice-box cp-notice-primary"
      data-testid="already-bootstrapped"
    >
      <p style="margin: 0 0 10px;">
        <strong>系统已完成初始化</strong>：公开注册保持关闭（registration_open=false），引导入口已永久关闭。
      </p>
      <router-link to="/login" class="cp-btn cp-btn-primary">前往登录控制台</router-link>
    </div>

    <div class="cp-form-stack" v-else-if="step === 'admin'">
      <div class="cp-notice-box">
        <div>
          公开注册状态：
          <span class="cp-badge">已关闭（仅限邀请）</span>
        </div>
        <div v-if="bootstrapStatus?.bootstrap_expires_at" class="cp-field-help" style="margin-top: 4px;">
          初始化令牌有效期截止：{{ formatUtcDateTime(bootstrapStatus.bootstrap_expires_at) }}
        </div>
      </div>

      <form class="cp-form-stack" @submit.prevent="handleBootstrapSubmit" data-testid="bootstrap-form">
        <div class="cp-field-group">
          <label for="bs-token">一次性初始化令牌 *</label>
          <input
            id="bs-token"
            v-model="bootstrapToken"
            type="text"
            class="cp-input"
            autocomplete="off"
            placeholder="从服务端 CLI 输出复制 15 分钟有效令牌"
            required
          />
        </div>

        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="bs-username">管理员用户名 *</label>
            <input
              id="bs-username"
              v-model="username"
              type="text"
              class="cp-input"
              autocomplete="username"
              placeholder="至少 3 位字符"
              required
            />
          </div>
          <div class="cp-field-group">
            <label for="bs-email">管理员邮箱 *</label>
            <input
              id="bs-email"
              v-model="email"
              type="email"
              class="cp-input"
              autocomplete="email"
              placeholder="admin@example.com"
              required
            />
          </div>
        </div>

        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="bs-display-name">显示名称</label>
            <input
              id="bs-display-name"
              v-model="displayName"
              type="text"
              class="cp-input"
              placeholder="可选，默认使用用户名"
            />
          </div>
          <div class="cp-field-group">
            <label for="bs-timezone">默认 IANA 时区</label>
            <select id="bs-timezone" v-model="timezone" class="cp-select">
              <option v-for="tz in COMMON_TIMEZONES" :key="tz" :value="tz">{{ tz }}</option>
            </select>
          </div>
        </div>

        <div class="cp-field-group">
          <label for="bs-password">设置强密码 *</label>
          <input
            id="bs-password"
            v-model="password"
            type="password"
            class="cp-input"
            autocomplete="new-password"
            placeholder="至少 12 位，含大小写/数字/符号中至少 3 类"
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
          <label for="bs-confirm-password">确认密码 *</label>
          <input
            id="bs-confirm-password"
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

        <p v-if="formValidationError" class="cp-field-error" role="alert">
          {{ formValidationError }}
        </p>

        <DisabledActionHint
          id="bs-submit"
          :disabled="!canSubmitAdmin"
          :reason="
            rateLimit.secondsLeft.value > 0
              ? `触发限流，请等待 ${rateLimit.secondsLeft.value} 秒`
              : '请完整填写令牌、用户名、邮箱与符合强度要求的密码'
          "
        >
          <template #default="{ describedBy }">
            <button
              type="submit"
              class="cp-btn cp-btn-primary"
              style="width: 100%;"
              :disabled="!canSubmitAdmin"
              :aria-describedby="describedBy"
              data-testid="bootstrap-submit-btn"
            >
              {{ submitting ? '正在初始化…' : '创建首位超级管理员并继续绑定 MFA' }}
            </button>
          </template>
        </DisabledActionHint>
      </form>
    </div>

    <div class="cp-form-stack" v-else-if="step === 'mfa'">
      <div class="cp-notice-box cp-notice-warning" data-testid="mandatory-mfa-step">
        <strong>安全要求（ID-01）：</strong>超级管理员必须绑定至少一种多因素认证（TOTP 认证器或 Passkey）后方可进入控制台。
      </div>

      <div class="cp-tabs" role="tablist">
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: mfaTab === 'totp' }"
          data-testid="bs-mfa-tab-totp"
          @click="mfaTab = 'totp'; localError = null; formValidationError = ''"
        >
          绑定 TOTP 认证器
        </button>
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: mfaTab === 'passkey' }"
          data-testid="bs-mfa-tab-passkey"
          @click="mfaTab = 'passkey'; localError = null; formValidationError = ''"
        >
          注册 Passkey 硬件密钥
        </button>
      </div>

      <p v-if="formValidationError" class="cp-field-error" role="alert">
        {{ formValidationError }}
      </p>

      <div v-if="mfaTab === 'totp'" class="cp-form-stack">
        <div v-if="totpSetup" class="cp-form-stack">
          <div style="display: flex; flex-wrap: wrap; gap: 14px; align-items: center;">
            <div v-if="totpQrSvg" class="cp-qr-wrap" v-html="totpQrSvg" />
            <div class="cp-form-stack" style="flex: 1; min-width: 200px;">
              <p class="cp-field-help">使用 1Password / Google Authenticator / Bitwarden 扫描左侧二维码，或手动录入密钥：</p>
              <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
                <code data-testid="totp-secret">{{ totpSetup.secret }}</code>
                <button type="button" class="cp-btn cp-btn-sm" @click="copySecret">
                  {{ copiedSecret ? '已复制 ✓' : '复制密钥' }}
                </button>
              </div>
            </div>
          </div>

          <form class="cp-form-stack" @submit.prevent="handleConfirmTotp">
            <div class="cp-field-group">
              <label for="bs-totp-code">输入 6 位动态验证码完成激活</label>
              <input
                id="bs-totp-code"
                v-model="totpCode"
                type="text"
                inputmode="numeric"
                maxlength="6"
                class="cp-input"
                placeholder="123456"
                required
              />
            </div>
            <button
              type="submit"
              class="cp-btn cp-btn-primary"
              :disabled="totpBusy || !/^\d{6}$/.test(totpCode.trim())"
              data-testid="bs-totp-confirm-btn"
            >
              {{ totpBusy ? '验证中…' : '确认绑定 TOTP' }}
            </button>
          </form>
        </div>
        <button v-else type="button" class="cp-btn cp-btn-primary" :disabled="totpBusy" @click="initTotpSetup">
          生成 TOTP 绑定二维码
        </button>
      </div>

      <div v-else class="cp-form-stack">
        <div class="cp-field-group">
          <label for="bs-pk-label">Passkey 设备标签</label>
          <input id="bs-pk-label" v-model="passkeyLabel" type="text" class="cp-input" />
        </div>
        <DisabledActionHint
          id="bs-pk-btn"
          :disabled="!webAuthnReady || passkeyBusy"
          reason="当前环境不支持 WebAuthn，请使用现代 HTTPS 浏览器或切换至 TOTP"
        >
          <template #default="{ describedBy }">
            <button
              type="button"
              class="cp-btn cp-btn-primary"
              :disabled="!webAuthnReady || passkeyBusy"
              :aria-describedby="describedBy"
              data-testid="bs-passkey-register-btn"
              @click="handleRegisterPasskey"
            >
              {{ passkeyBusy ? '等待安全密钥响应…' : '立即注册 Passkey' }}
            </button>
          </template>
        </DisabledActionHint>
      </div>
    </div>

    <div class="cp-form-stack" v-else>
      <div class="cp-notice-box cp-notice-success" data-testid="bootstrap-complete">
        <strong>✓ 初始化与 MFA 安全绑定已完成！</strong>
        <p style="margin: 6px 0 0;">建议立即生成一次性恢复码并离线保存，以备主 MFA 设备遗失时应急登录。</p>
      </div>

      <div v-if="recoveryCodes.length > 0" class="cp-card">
        <h3 style="margin: 0 0 8px; font-size: 14px;">一次性恢复码（仅展示一次）</h3>
        <div class="cp-grid-2">
          <code v-for="code in recoveryCodes" :key="code">{{ code }}</code>
        </div>
      </div>

      <div class="cp-access-actions">
        <button
          v-if="recoveryCodes.length === 0"
          type="button"
          class="cp-btn"
          :disabled="recoveryBusy"
          @click="handleGenerateRecoveryCodes"
        >
          {{ recoveryBusy ? '生成中…' : '生成一次性恢复码' }}
        </button>
        <button type="button" class="cp-btn cp-btn-primary" data-testid="enter-console-btn" @click="finishBootstrap">
          进入 CloudPilot 控制台
        </button>
      </div>
    </div>
  </section>
</template>
