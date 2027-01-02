<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { setAuthenticatedUser, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal, { type DangerModalMode } from '@/shell/ConfirmDangerModal.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import { accessApi } from '../api'
import '../access.css'
import {
  copyToClipboard,
  formatUtcDateTime,
  isWebAuthnSupported,
  normalizeTotpInput,
  runPasskeyRegistration,
} from '../helpers'
import { buildQrSvg } from '../qr'

const auth = useAuthStore()

const loading = ref(true)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const passkeys = ref<ApiSchemas['PasskeyItem'][]>([])
const sessions = ref<ApiSchemas['SessionItem'][]>([])

// TOTP enrollment state
const totpSetup = ref<ApiSchemas['TotpSetupResponse'] | null>(null)
const totpCode = ref('')
const totpBusy = ref(false)
const copiedSecret = ref(false)

// Passkey register state
const newPasskeyLabel = ref('')
const passkeyBusy = ref(false)

// Recovery codes state (shown once)
const recoveryCodes = ref<string[]>([])
const recoveryGeneratedAt = ref<string | null>(null)
const recoveryBusy = ref(false)
const copiedCodes = ref(false)

// Danger confirm modal state
const dangerOpen = ref(false)
const dangerMode = ref<DangerModalMode>('high_risk')
const dangerTitle = ref('')
const dangerResourceName = ref('')
const dangerImpact = ref('')
const dangerRequireText = ref(false)
const dangerLoading = ref(false)
const pendingDangerAction = ref<(() => Promise<void>) | null>(null)

const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const totpEnabled = computed(() => Boolean(auth.state.user?.totp_enabled))
const webAuthnReady = computed(() => isWebAuthnSupported())

const cannotRemoveTotp = computed(
  () => isSuperAdmin.value && totpEnabled.value && passkeys.value.length === 0,
)
const cannotRemoveLastPasskey = computed(
  () => isSuperAdmin.value && !totpEnabled.value && passkeys.value.length <= 1,
)

const totpQrSvg = computed(() =>
  totpSetup.value?.otpauth_uri ? buildQrSvg(totpSetup.value.otpauth_uri, 172) : null,
)

function clearTotpSecrets() {
  totpSetup.value = null
  totpCode.value = ''
}

function clearRecoverySecrets() {
  recoveryCodes.value = []
  recoveryGeneratedAt.value = null
}

function clearAllSecrets() {
  clearTotpSecrets()
  clearRecoverySecrets()
  pendingDangerAction.value = null
}

function handleTotpInput(event: Event) {
  const target = event.target as HTMLInputElement
  const normalized = normalizeTotpInput(target.value)
  totpCode.value = normalized
  target.value = normalized
}

function handleTotpPaste(event: ClipboardEvent) {
  const pasted = event.clipboardData?.getData('text')
  if (pasted) {
    event.preventDefault()
    const normalized = normalizeTotpInput(pasted)
    totpCode.value = normalized
    const target = event.target as HTMLInputElement | null
    if (target) target.value = normalized
  }
}

async function loadSecurityData() {
  loading.value = true
  localError.value = null
  try {
    const [pkList, sessList] = await Promise.all([
      accessApi.listPasskeys(),
      accessApi.listSessions(),
    ])
    passkeys.value = pkList
    sessions.value = sessList
    auth.markDataFresh()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function startTotpSetup() {
  totpBusy.value = true
  localError.value = null
  try {
    totpSetup.value = await accessApi.setupTotp()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    totpBusy.value = false
  }
}

async function confirmTotpSetup() {
  if (!totpSetup.value) return
  totpBusy.value = true
  localError.value = null
  try {
    await accessApi.confirmTotp({
      setup_token: totpSetup.value.setup_token,
      code: normalizeTotpInput(totpCode.value),
    })
    if (auth.state.user) {
      setAuthenticatedUser({ ...auth.state.user, totp_enabled: true })
    }
    clearTotpSecrets()
    notice.value = 'TOTP 动态验证码已成功启用。'
    auth.announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    totpBusy.value = false
  }
}

function requestDisableTotp() {
  if (cannotRemoveTotp.value) return
  dangerMode.value = 'high_risk'
  dangerTitle.value = '停用 TOTP 动态验证码'
  dangerResourceName.value = auth.state.user?.username || '当前账号'
  dangerImpact.value = '停用后账号将不再通过 TOTP 认证器校验，但已有 Passkey 仍有效。'
  dangerRequireText.value = false
  pendingDangerAction.value = async () => {
    await accessApi.disableTotp()
    if (auth.state.user) {
      setAuthenticatedUser({ ...auth.state.user, totp_enabled: false })
    }
    notice.value = '已停用 TOTP 动态验证码。'
  }
  dangerOpen.value = true
}

async function handleRegisterPasskey() {
  passkeyBusy.value = true
  localError.value = null
  notice.value = ''
  try {
    const opts = await accessApi.passkeyRegisterOptions()
    const credential = await runPasskeyRegistration(opts.public_key_options)
    const created = await accessApi.passkeyRegisterVerify({
      challenge_id: opts.challenge_id,
      credential,
      label: newPasskeyLabel.value.trim() || '新安全密钥',
    })
    passkeys.value = [...passkeys.value, created]
    if (auth.state.user) {
      setAuthenticatedUser({ ...auth.state.user, passkey_count: passkeys.value.length })
    }
    newPasskeyLabel.value = ''
    notice.value = `已成功注册 Passkey「${created.label}」。`
  } catch (err) {
    if (err instanceof ApiError) {
      localError.value = err
    } else {
      localError.value = new ApiError({
        status: 0,
        code: 'WEBAUTHN_ERROR',
        message: err instanceof Error && err.message ? err.message : 'Passkey 注册失败或已被取消',
        requestId: '',
        retryable: true,
      })
    }
  } finally {
    passkeyBusy.value = false
  }
}

function requestDeletePasskey(pk: ApiSchemas['PasskeyItem']) {
  if (cannotRemoveLastPasskey.value) return
  dangerMode.value = 'high_risk'
  dangerTitle.value = '移除 Passkey 安全密钥'
  dangerResourceName.value = pk.label
  dangerImpact.value = `移除后无法再使用「${pk.label}」免密登录或二次重认证。`
  dangerRequireText.value = false
  pendingDangerAction.value = async () => {
    await accessApi.deletePasskey(pk.id)
    passkeys.value = passkeys.value.filter((item) => item.id !== pk.id)
    if (auth.state.user) {
      setAuthenticatedUser({ ...auth.state.user, passkey_count: passkeys.value.length })
    }
    notice.value = `已移除 Passkey「${pk.label}」。`
  }
  dangerOpen.value = true
}

function requestRegenerateRecoveryCodes() {
  dangerMode.value = 'high_risk'
  dangerTitle.value = '重新生成一次性恢复码'
  dangerResourceName.value = '恢复码列表'
  dangerImpact.value = '重新生成后，之前保存的所有未使用恢复码将立即全部作废。新恢复码仅展示一次。'
  dangerRequireText.value = false
  pendingDangerAction.value = async () => {
    recoveryBusy.value = true
    try {
      const res = await accessApi.regenerateRecoveryCodes()
      recoveryCodes.value = res.codes
      recoveryGeneratedAt.value = res.generated_at
      notice.value = '已生成新的一次性恢复码，请立即离线保存。'
    } finally {
      recoveryBusy.value = false
    }
  }
  dangerOpen.value = true
}

async function handleRevokeSession(sess: ApiSchemas['SessionItem']) {
  if (sess.current) return
  localError.value = null
  try {
    await accessApi.revokeSession(sess.id)
    sessions.value = sessions.value.filter((s) => s.id !== sess.id)
    notice.value = `已强制下线设备（IP: ${sess.ip_address}）。`
    auth.announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

function requestRevokeAllOtherSessions() {
  dangerMode.value = 'high_risk'
  dangerTitle.value = '注销全部其他登录设备'
  dangerResourceName.value = '其他活跃会话'
  dangerImpact.value = '将立即撤销除当前会话外的所有设备会话并断开对应的 SSE 事件流。'
  dangerRequireText.value = false
  pendingDangerAction.value = async () => {
    await accessApi.revokeAllOtherSessions()
    sessions.value = sessions.value.filter((s) => s.current)
    notice.value = '已强制注销全部其他登录设备。'
  }
  dangerOpen.value = true
}

async function executeDangerConfirm() {
  if (!pendingDangerAction.value) return
  dangerLoading.value = true
  localError.value = null
  try {
    await pendingDangerAction.value()
    dangerOpen.value = false
    pendingDangerAction.value = null
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    dangerLoading.value = false
  }
}

async function handleCopySecret() {
  if (!totpSetup.value?.secret) return
  await copyToClipboard(totpSetup.value.secret)
  copiedSecret.value = true
  setTimeout(() => {
    copiedSecret.value = false
  }, 1500)
}

async function handleCopyRecoveryCodes() {
  if (recoveryCodes.value.length === 0) return
  await copyToClipboard(recoveryCodes.value.join('\n'))
  copiedCodes.value = true
  setTimeout(() => {
    copiedCodes.value = false
  }, 1500)
}

onMounted(() => {
  void loadSecurityData()
})

onBeforeUnmount(() => {
  clearAllSecrets()
})
</script>

<template>
  <section class="cp-page" aria-label="多因素认证与登录设备">
    <PageHeader
      title="多因素认证与登录设备"
      subtitle="管理 TOTP 动态认证器、Passkey 安全密钥、单次有效恢复码与活跃会话。"
      :show-search-link="true"
      :show-bell-link="true"
    >
      <template #actions>
        <button type="button" class="cp-btn cp-btn-sm" @click="loadSecurityData">
          <CpIcon name="refresh" :size="16" />
          <span>刷新</span>
        </button>
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" @dismiss="localError = null" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" data-testid="security-notice">
      {{ notice }}
    </div>

    <div v-if="loading" class="cp-skeleton-grid" role="status" aria-label="正在加载安全设置">
      <div v-for="i in 3" :key="i" class="cp-skeleton-card">
        <div class="cp-skeleton-line" style="width: 50%" />
        <div class="cp-skeleton-line" style="width: 85%" />
      </div>
    </div>

    <div v-else class="cp-form-stack">
      <div class="cp-grid-2">
        <!-- Card 1: TOTP -->
        <article class="cp-card cp-form-stack" data-testid="totp-card">
          <div class="cp-access-header" style="align-items: center;">
            <div class="cp-sec-card-title">
              <span class="cp-sec-icon-box" aria-hidden="true">
                <CpIcon name="shield" :size="18" />
              </span>
              <h2 style="margin: 0; font-size: 18px;">TOTP 动态验证码</h2>
            </div>
            <span class="cp-badge" :class="totpEnabled ? 'cp-badge-success' : 'cp-badge-warning'">
              {{ totpEnabled ? '✓ 已启用' : '未启用' }}
            </span>
          </div>

          <div v-if="totpEnabled" class="cp-form-stack">
            <p class="cp-field-help">登录与 5 分钟高危重认证时可使用 TOTP 6 位动态码。</p>
            <DisabledActionHint
              id="disable-totp-hint"
              :disabled="cannotRemoveTotp"
              reason="超级管理员至少需保留一种 MFA（TOTP 或 Passkey），请先注册 Passkey 再停用 TOTP"
            >
              <template #default="{ describedBy }">
                <button
                  type="button"
                  class="cp-btn cp-btn-warning"
                  :disabled="cannotRemoveTotp"
                  :aria-describedby="describedBy"
                  data-testid="disable-totp-btn"
                  @click="requestDisableTotp"
                >
                  停用 TOTP
                </button>
              </template>
            </DisabledActionHint>
          </div>

          <div v-else class="cp-form-stack">
            <div v-if="totpSetup" class="cp-form-stack" data-testid="totp-setup-panel">
              <div class="cp-sec-qr-row">
                <div v-if="totpQrSvg" class="cp-qr-wrap" v-html="totpQrSvg" />
                <div class="cp-form-stack" style="flex: 1; min-width: 180px;">
                  <span class="cp-field-help">Base32 手动密钥（离开即清除）：</span>
                  <code class="cp-mono" style="word-break: break-all;" data-testid="security-totp-secret">
                    {{ totpSetup.secret }}
                  </code>
                  <button type="button" class="cp-btn cp-btn-sm" @click="handleCopySecret">
                    <CpIcon :name="copiedSecret ? 'check' : 'copy'" :size="14" />
                    <span>{{ copiedSecret ? '已复制' : '复制密钥' }}</span>
                  </button>
                </div>
              </div>
              <form class="cp-form-stack" @submit.prevent="confirmTotpSetup">
                <div class="cp-field-group">
                  <label for="sec-totp-code">输入认证器显示的 6 位验证码</label>
                  <input
                    id="sec-totp-code"
                    :value="totpCode"
                    type="text"
                    inputmode="numeric"
                    autocomplete="one-time-code"
                    class="cp-input cp-mono"
                    placeholder="123456"
                    required
                    @input="handleTotpInput"
                    @paste="handleTotpPaste"
                  />
                </div>
                <div class="cp-access-actions">
                  <button
                    type="submit"
                    class="cp-btn cp-btn-primary"
                    :disabled="totpBusy || !/^\d{6}$/.test(totpCode.trim())"
                    data-testid="confirm-totp-btn"
                  >
                    确认启用 TOTP
                  </button>
                  <button type="button" class="cp-btn" data-testid="cancel-totp-btn" @click="clearTotpSecrets">
                    取消并清除密钥
                  </button>
                </div>
              </form>
            </div>
            <button
              v-else
              type="button"
              class="cp-btn cp-btn-primary"
              :disabled="totpBusy"
              data-testid="start-totp-btn"
              @click="startTotpSetup"
            >
              启用 TOTP 认证器
            </button>
          </div>
        </article>

        <!-- Card 2: Recovery Codes -->
        <article class="cp-card cp-form-stack" data-testid="recovery-codes-card">
          <div class="cp-access-header" style="align-items: center;">
            <div class="cp-sec-card-title">
              <span class="cp-sec-icon-box" aria-hidden="true">
                <CpIcon name="lock" :size="18" />
              </span>
              <h2 style="margin: 0; font-size: 18px;">一次性应急恢复码</h2>
            </div>
            <span class="cp-badge">单次消费 · 仅存摘要</span>
          </div>
          <p class="cp-field-help">
            恢复码仅在生成时明文展示一次，离开或关闭后自动从页面内存清除。每次使用后立即失效。
          </p>

          <div v-if="recoveryCodes.length > 0" class="cp-notice-box cp-notice-warning" data-testid="recovery-codes-display">
            <div class="cp-access-header" style="align-items: center; margin-bottom: 8px;">
              <strong>请立即复制保存（离开后不再显示）：</strong>
              <div class="cp-row-actions">
                <button type="button" class="cp-btn cp-btn-sm" @click="handleCopyRecoveryCodes">
                  <CpIcon :name="copiedCodes ? 'check' : 'copy'" :size="14" />
                  <span>{{ copiedCodes ? '已复制' : '复制全部' }}</span>
                </button>
                <button type="button" class="cp-btn cp-btn-sm" data-testid="clear-recovery-codes-btn" @click="clearRecoverySecrets">
                  隐藏并清除
                </button>
              </div>
            </div>
            <div class="cp-grid-2">
              <code v-for="c in recoveryCodes" :key="c" class="cp-mono">{{ c }}</code>
            </div>
            <p v-if="recoveryGeneratedAt" class="cp-field-help cp-num" style="margin-top: 8px;">
              生成时间：{{ formatUtcDateTime(recoveryGeneratedAt) }}
            </p>
          </div>

          <button
            type="button"
            class="cp-btn cp-btn-warning"
            :disabled="recoveryBusy"
            data-testid="regenerate-recovery-btn"
            @click="requestRegenerateRecoveryCodes"
          >
            {{ recoveryBusy ? '生成中…' : '重新生成恢复码' }}
          </button>
        </article>
      </div>

      <!-- Card 3: Passkeys -->
      <article class="cp-card cp-form-stack" data-testid="passkeys-card">
        <div class="cp-access-header" style="align-items: center;">
          <div class="cp-sec-card-title">
            <span class="cp-sec-icon-box" aria-hidden="true">
              <CpIcon name="key" :size="18" />
            </span>
            <div>
              <h2 style="margin: 0; font-size: 18px;">Passkey 安全密钥（WebAuthn）</h2>
              <p class="cp-field-help">支持无密码登录与 5 分钟高危重认证。</p>
            </div>
          </div>
          <span class="cp-badge cp-badge-primary cp-num">已注册：{{ passkeys.length }}</span>
        </div>

        <form class="cp-access-actions" @submit.prevent="handleRegisterPasskey">
          <input
            v-model="newPasskeyLabel"
            type="text"
            class="cp-input"
            style="max-width: 280px;"
            aria-label="Passkey 设备名称"
            placeholder="设备备注，如 YubiKey 5C"
          />
          <DisabledActionHint
            id="reg-passkey-hint"
            :disabled="!webAuthnReady || passkeyBusy"
            reason="当前浏览器或测试环境不支持 WebAuthn"
          >
            <template #default="{ describedBy }">
              <button
                type="submit"
                class="cp-btn cp-btn-primary"
                :disabled="!webAuthnReady || passkeyBusy"
                :aria-describedby="describedBy"
                data-testid="register-passkey-btn"
              >
                {{ passkeyBusy ? '等待安全密钥…' : '+ 注册新 Passkey' }}
              </button>
            </template>
          </DisabledActionHint>
        </form>

        <div v-if="passkeys.length === 0" class="cp-notice-box">尚未注册 Passkey。</div>
        <div v-else class="cp-table-card">
          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>密钥名称</th>
                  <th>注册时间</th>
                  <th>最近使用</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="pk in passkeys" :key="pk.id" :data-testid="`passkey-row-${pk.id}`">
                  <td><strong>{{ pk.label }}</strong></td>
                  <td class="cp-num">{{ formatUtcDateTime(pk.created_at) }}</td>
                  <td class="cp-num">{{ formatUtcDateTime(pk.last_used_at) }}</td>
                  <td>
                    <DisabledActionHint
                      :id="`del-pk-${pk.id}`"
                      :disabled="cannotRemoveLastPasskey"
                      reason="超级管理员至少需保留一种 MFA（TOTP 或 Passkey）"
                    >
                      <template #default="{ describedBy }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-danger"
                          :disabled="cannotRemoveLastPasskey"
                          :aria-describedby="describedBy"
                          :data-testid="`delete-passkey-${pk.id}`"
                          @click="requestDeletePasskey(pk)"
                        >
                          移除
                        </button>
                      </template>
                    </DisabledActionHint>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="cp-mobile-cards">
          <div v-for="pk in passkeys" :key="`m:${pk.id}`" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ pk.label }}</strong>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-danger"
                :disabled="cannotRemoveLastPasskey"
                @click="requestDeletePasskey(pk)"
              >
                移除
              </button>
            </div>
            <div class="cp-field-help cp-num">注册：{{ formatUtcDateTime(pk.created_at) }}</div>
          </div>
        </div>
      </article>

      <!-- Card 4: Active Devices / Sessions -->
      <article class="cp-card cp-form-stack" data-testid="sessions-card">
        <div class="cp-access-header" style="align-items: center;">
          <div class="cp-sec-card-title">
            <span class="cp-sec-icon-box" aria-hidden="true">
              <CpIcon name="desktop" :size="18" />
            </span>
            <div>
              <h2 style="margin: 0; font-size: 18px;">活跃登录设备与会话</h2>
              <p class="cp-field-help">强制下线会立即撤销对应 HttpOnly 会话并断开其实时事件订阅。</p>
            </div>
          </div>
          <button
            type="button"
            class="cp-btn cp-btn-sm cp-btn-warning"
            :disabled="sessions.filter((s) => !s.current).length === 0"
            data-testid="revoke-all-sessions-btn"
            @click="requestRevokeAllOtherSessions"
          >
            注销全部其他设备
          </button>
        </div>

        <div class="cp-table-card">
          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>来源 IP</th>
                  <th>设备 / User-Agent</th>
                  <th>最近活跃</th>
                  <th>过期时间</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="sess in sessions"
                  :key="sess.id"
                  :class="{ 'is-selected': sess.current, 'cp-session-current': sess.current }"
                  :data-testid="`session-row-${sess.id}`"
                >
                  <td>
                    <strong class="cp-num">{{ sess.ip_address }}</strong>
                    <span
                      v-if="sess.current"
                      class="cp-badge cp-badge-success"
                      style="margin-left: 6px;"
                      data-testid="current-session-badge"
                    >
                      当前设备
                    </span>
                  </td>
                  <td>{{ sess.user_agent || '未知客户端' }}</td>
                  <td class="cp-num">{{ formatUtcDateTime(sess.last_seen_at || sess.created_at) }}</td>
                  <td class="cp-num">{{ formatUtcDateTime(sess.expires_at) }}</td>
                  <td>
                    <DisabledActionHint
                      :id="`revoke-sess-${sess.id}`"
                      :disabled="sess.current"
                      reason="当前会话请通过个人菜单「退出登录」注销"
                    >
                      <template #default="{ describedBy }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-danger"
                          :disabled="sess.current"
                          :aria-describedby="describedBy"
                          :data-testid="`force-logout-session-${sess.id}`"
                          @click="handleRevokeSession(sess)"
                        >
                          强制下线
                        </button>
                      </template>
                    </DisabledActionHint>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="cp-mobile-cards">
          <div
            v-for="sess in sessions"
            :key="`m:${sess.id}`"
            class="cp-mobile-card"
            :class="{ 'cp-session-current-card': sess.current }"
          >
            <div class="cp-mobile-card-row">
              <strong class="cp-num">{{ sess.ip_address }}</strong>
              <span v-if="sess.current" class="cp-badge cp-badge-success">当前设备</span>
            </div>
            <div class="cp-field-help">{{ sess.user_agent || '未知客户端' }}</div>
            <div class="cp-field-help cp-num">最近活跃：{{ formatUtcDateTime(sess.last_seen_at || sess.created_at) }}</div>
            <button
              type="button"
              class="cp-btn cp-btn-sm cp-btn-danger"
              :disabled="sess.current"
              @click="handleRevokeSession(sess)"
            >
              {{ sess.current ? '当前会话' : '强制下线' }}
            </button>
          </div>
        </div>
      </article>
    </div>

    <ConfirmDangerModal
      :open="dangerOpen"
      :mode="dangerMode"
      :title="dangerTitle"
      :resource-name="dangerResourceName"
      :impact-summary="dangerImpact"
      :require-confirm-text="dangerRequireText"
      :requires-reauth="true"
      :loading="dangerLoading"
      @close="dangerOpen = false; pendingDangerAction = null"
      @request-reauth="auth.openReauthModal(dangerTitle)"
      @confirm="executeDangerConfirm"
    />
  </section>
</template>

<style scoped>
.cp-sec-card-title {
  display: flex;
  align-items: center;
  gap: 10px;
}

.cp-sec-icon-box {
  width: 36px;
  height: 36px;
  border-radius: 10px;
  background: var(--cp-primary-bg);
  color: var(--cp-primary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.cp-sec-qr-row {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  align-items: center;
  padding: 12px;
  border-radius: var(--cp-radius-sm);
  background: var(--cp-surface-muted);
  border: 1px solid var(--cp-border);
}

.cp-session-current-card {
  border-color: var(--cp-primary-border);
  background: rgba(213, 251, 239, 0.35);
}
</style>
