<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { ApiError } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore, type ReauthRequest } from './authStore'

export type ReauthMethod = ReauthRequest['method']

const props = withDefaults(
  defineProps<{
    open?: boolean
    actionLabel?: string | null
    allowTotp?: boolean
    allowPasskey?: boolean
    onPasskeyAssert?: () => Promise<{
      challengeId: string
      credential: Record<string, unknown>
    }>
  }>(),
  {
    open: undefined,
    actionLabel: null,
    allowTotp: true,
    allowPasskey: true,
    onPasskeyAssert: undefined,
  },
)

const emit = defineEmits<{
  close: []
  verified: [reauthenticatedUntil: string]
}>()

const auth = useAuthStore()

const isOpen = computed(() => (props.open !== undefined ? props.open : auth.state.reauthModalOpen))
const displayActionLabel = computed(
  () => props.actionLabel || auth.state.reauthActionLabel || '执行高危敏感操作',
)

const backdropRef = ref<HTMLElement | null>(null)
const dialogRef = ref<HTMLElement | null>(null)
const tablistRef = ref<HTMLElement | null>(null)
const previousFocus = ref<HTMLElement | null>(null)
const method = ref<ReauthMethod>('password')
const password = ref('')
const totpCode = ref('')
const submitting = ref(false)
const errorMessage = ref('')
const errorRequestId = ref('')

const availableMethods = computed<ReauthMethod[]>(() => {
  const list: ReauthMethod[] = ['password']
  if (props.allowTotp) list.push('totp')
  if (props.allowPasskey) list.push('passkey')
  return list
})

const canSubmit = computed(() => {
  if (submitting.value) return false
  if (method.value === 'password') return password.value.length > 0
  if (method.value === 'totp') return /^\d{6}$/.test(totpCode.value.trim())
  return true
})

function clearSensitiveFields() {
  password.value = ''
  totpCode.value = ''
  errorMessage.value = ''
  errorRequestId.value = ''
}

function resetForm() {
  clearSensitiveFields()
  method.value = auth.state.user?.totp_enabled && props.allowTotp ? 'totp' : 'password'
}

async function handleTablistKeydown(event: KeyboardEvent) {
  const methods = availableMethods.value
  if (methods.length <= 1) return
  const currentIdx = methods.indexOf(method.value)
  if (currentIdx === -1) return

  let nextIdx = currentIdx
  if (event.key === 'ArrowRight') {
    nextIdx = (currentIdx + 1) % methods.length
  } else if (event.key === 'ArrowLeft') {
    nextIdx = (currentIdx - 1 + methods.length) % methods.length
  } else if (event.key === 'Home') {
    nextIdx = 0
  } else if (event.key === 'End') {
    nextIdx = methods.length - 1
  } else {
    return
  }

  event.preventDefault()
  const nextMethod = methods[nextIdx]
  if (!nextMethod) return
  method.value = nextMethod
  await nextTick()
  const targetTab = tablistRef.value?.querySelector<HTMLElement>(
    `[data-testid="reauth-tab-${nextMethod}"]`,
  )
  targetTab?.focus()
}

function getFocusableElements(): HTMLElement[] {
  if (!dialogRef.value) return []
  const selector = [
    'button:not(:disabled)',
    'a[href]',
    'input:not(:disabled)',
    '[tabindex]:not([tabindex="-1"])',
  ].join(', ')
  return Array.from(dialogRef.value.querySelectorAll<HTMLElement>(selector))
}

function closeModal(verified = false) {
  clearSensitiveFields()
  if (props.open === undefined) {
    auth.closeReauthModal(verified)
  }
  emit('close')
}

function isTopmostModal(): boolean {
  if (typeof document === 'undefined' || !backdropRef.value) return true
  const backdrops = Array.from(document.querySelectorAll<HTMLElement>('.cp-modal-backdrop'))
  if (backdrops.length <= 1) return true
  let topEl: HTMLElement | null = null
  let topZ = -Infinity
  for (const el of backdrops) {
    const rawZ = typeof window !== 'undefined' ? Number.parseInt(window.getComputedStyle(el).zIndex || '0', 10) : 0
    const z = Number.isFinite(rawZ) ? rawZ : 0
    if (z >= topZ) {
      topZ = z
      topEl = el
    }
  }
  return topEl === backdropRef.value
}

function handleKeydown(event: KeyboardEvent) {
  if (!isOpen.value || !isTopmostModal()) return
  if (event.key === 'Escape') {
    event.preventDefault()
    closeModal(false)
    return
  }
  if (event.key === 'Tab') {
    const focusables = getFocusableElements()
    if (focusables.length === 0) return
    const first = focusables[0]
    const last = focusables[focusables.length - 1]
    if (!first || !last) return
    const active = document.activeElement as HTMLElement | null
    if (event.shiftKey) {
      if (active === first || !dialogRef.value?.contains(active)) {
        event.preventDefault()
        last.focus()
      }
    } else if (active === last || !dialogRef.value?.contains(active)) {
      event.preventDefault()
      first.focus()
    }
  }
}

watch(
  isOpen,
  async (openVal, wasOpen) => {
    if (openVal) {
      previousFocus.value =
        typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null
      resetForm()
      if (typeof window !== 'undefined') {
        window.addEventListener('keydown', handleKeydown)
      }
      await nextTick()
      const focusables = getFocusableElements()
      focusables[0]?.focus()
    } else {
      clearSensitiveFields()
      if (typeof window !== 'undefined') {
        window.removeEventListener('keydown', handleKeydown)
      }
      if (wasOpen) {
        previousFocus.value?.focus?.()
        previousFocus.value = null
      }
    }
  },
  { immediate: true },
)

onBeforeUnmount(() => {
  clearSensitiveFields()
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', handleKeydown)
  }
})

async function handleSubmit() {
  if (!canSubmit.value) return
  errorMessage.value = ''
  errorRequestId.value = ''
  submitting.value = true

  try {
    let payload: ReauthRequest
    if (method.value === 'password') {
      payload = { method: 'password', password: password.value }
    } else if (method.value === 'totp') {
      payload = { method: 'totp', totp_code: totpCode.value.trim() }
    } else {
      if (!props.onPasskeyAssert) {
        errorMessage.value = '当前环境未配置 Passkey 浏览器凭据适配器，请改用密码或 TOTP 验证。'
        submitting.value = false
        return
      }
      const assertion = await props.onPasskeyAssert()
      payload = {
        method: 'passkey',
        passkey_challenge_id: assertion.challengeId,
        passkey_credential: assertion.credential,
      }
    }

    const res = await auth.performReauth(payload)
    password.value = ''
    totpCode.value = ''
    emit('verified', res.reauthenticated_until)
    closeModal(true)
  } catch (err) {
    if (err instanceof ApiError) {
      errorMessage.value = err.message
      errorRequestId.value = err.requestId
    } else if (err instanceof Error) {
      errorMessage.value = err.message
    } else {
      errorMessage.value = '重认证失败，请重试。'
    }
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <div
    v-if="isOpen"
    ref="backdropRef"
    class="cp-modal-backdrop cp-reauth-backdrop"
    data-testid="reauth-modal-backdrop"
    @click.self="closeModal(false)"
  >
    <div
      ref="dialogRef"
      class="cp-modal-dialog cp-reauth-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="cp-reauth-title"
      aria-describedby="cp-reauth-desc"
      data-testid="reauth-prompt-modal"
    >
      <header class="cp-reauth-header">
        <div class="cp-reauth-head-text">
          <span class="cp-badge cp-badge-primary">5 分钟安全重认证</span>
          <h2 id="cp-reauth-title" class="cp-reauth-title">验证身份以继续</h2>
        </div>
        <button
          type="button"
          class="cp-modal-close-btn"
          aria-label="关闭重认证弹窗"
          @click="closeModal(false)"
        >
          <CpIcon name="close" :size="18" />
        </button>
      </header>

      <form class="cp-reauth-form" @submit.prevent="handleSubmit">
        <div class="cp-reauth-body">
          <p id="cp-reauth-desc" class="cp-reauth-desc">
            操作说明：<strong>{{ displayActionLabel }}</strong>。验证通过后 5 分钟内有效，用于签发单次高危确认凭证。
          </p>

          <div
            ref="tablistRef"
            class="cp-method-tabs"
            role="tablist"
            aria-label="选择重认证方式"
            @keydown="handleTablistKeydown"
          >
            <button
              type="button"
              role="tab"
              class="cp-btn cp-btn-sm cp-tab-pill"
              :class="{ 'cp-btn-primary': method === 'password' }"
              :aria-selected="method === 'password'"
              :tabindex="method === 'password' ? 0 : -1"
              data-testid="reauth-tab-password"
              @click="method = 'password'"
            >
              账号密码
            </button>
            <button
              v-if="allowTotp"
              type="button"
              role="tab"
              class="cp-btn cp-btn-sm cp-tab-pill"
              :class="{ 'cp-btn-primary': method === 'totp' }"
              :aria-selected="method === 'totp'"
              :tabindex="method === 'totp' ? 0 : -1"
              data-testid="reauth-tab-totp"
              @click="method = 'totp'"
            >
              TOTP 口令
            </button>
            <button
              v-if="allowPasskey"
              type="button"
              role="tab"
              class="cp-btn cp-btn-sm cp-tab-pill"
              :class="{ 'cp-btn-primary': method === 'passkey' }"
              :aria-selected="method === 'passkey'"
              :tabindex="method === 'passkey' ? 0 : -1"
              data-testid="reauth-tab-passkey"
              @click="method = 'passkey'"
            >
              Passkey
            </button>
          </div>

          <div v-if="method === 'password'" class="cp-field">
            <label for="cp-reauth-password">当前账户密码</label>
            <input
              id="cp-reauth-password"
              v-model="password"
              type="password"
              class="cp-input"
              autocomplete="current-password"
              :aria-invalid="Boolean(errorMessage)"
              :aria-describedby="errorMessage ? 'cp-reauth-error' : undefined"
              data-testid="reauth-password-input"
            />
          </div>

          <div v-else-if="method === 'totp'" class="cp-field">
            <label for="cp-reauth-totp">6 位 TOTP 动态口令</label>
            <input
              id="cp-reauth-totp"
              v-model="totpCode"
              type="text"
              inputmode="numeric"
              maxlength="6"
              class="cp-input"
              placeholder="例如 123456"
              :aria-invalid="Boolean(errorMessage)"
              :aria-describedby="errorMessage ? 'cp-reauth-error' : undefined"
              data-testid="reauth-totp-input"
            />
          </div>

          <div v-else class="cp-passkey-box">
            <p class="cp-passkey-hint">点击下方按钮唤起浏览器 Passkey / 安全密钥验证。</p>
          </div>

          <div
            v-if="errorMessage"
            id="cp-reauth-error"
            class="cp-reauth-error"
            role="alert"
            data-testid="reauth-error-msg"
          >
            <span>{{ errorMessage }}</span>
            <code v-if="errorRequestId">（Request ID: {{ errorRequestId }}）</code>
          </div>
        </div>

        <footer class="cp-reauth-footer">
          <button
            type="button"
            class="cp-btn"
            data-testid="reauth-cancel-btn"
            @click="closeModal(false)"
          >
            取消
          </button>
          <button
            type="submit"
            class="cp-btn cp-btn-primary"
            :disabled="!canSubmit"
            data-testid="reauth-submit-btn"
          >
            {{ submitting ? '验证中…' : '确认验证' }}
          </button>
        </footer>
      </form>
    </div>
  </div>
</template>

<style scoped>
.cp-reauth-backdrop {
  position: fixed;
  inset: 0;
  z-index: 1050;
  background: var(--cp-backdrop, rgba(12, 31, 44, 0.36));
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
}

.cp-reauth-dialog {
  width: 100%;
  max-width: 520px;
  max-height: min(88dvh, calc(100dvh - 32px));
  background: var(--cp-surface, #FFFFFF);
  border: 1px solid var(--cp-border, #E3EAF0);
  border-radius: var(--cp-radius-modal, 20px);
  box-shadow: var(--cp-shadow-lg, 0 20px 56px rgba(15, 36, 56, 0.18));
  padding: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.cp-reauth-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 20px 24px 16px;
  border-bottom: 1px solid var(--cp-border, #E3EAF0);
  flex-shrink: 0;
}

.cp-reauth-head-text {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 8px;
}

.cp-reauth-title {
  margin: 0;
  font-size: 18px;
  line-height: 26px;
  font-weight: 700;
  color: var(--cp-text, #080B0D);
}

.cp-modal-close-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--cp-text-muted, #526176);
  cursor: pointer;
  flex-shrink: 0;
}

.cp-modal-close-btn:hover {
  background: var(--cp-surface-muted, #F4F6F9);
  color: var(--cp-text, #080B0D);
}

.cp-reauth-form {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-height: 0;
}

.cp-reauth-body {
  padding: 24px;
  overflow-y: auto;
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.cp-reauth-desc {
  margin: 0;
  color: var(--cp-text-muted, #526176);
  font-size: 14px;
  line-height: 21px;
}

.cp-method-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.cp-tab-pill {
  border-radius: 10px;
}

.cp-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.cp-field label {
  font-weight: 600;
  font-size: 13px;
  color: var(--cp-text, #080B0D);
}

.cp-passkey-box {
  padding: 12px 14px;
  background: var(--cp-surface-muted, #F4F6F9);
  border-radius: 12px;
}

.cp-passkey-hint {
  margin: 0;
  font-size: 13px;
  color: var(--cp-text-muted, #526176);
}

.cp-reauth-error {
  padding: 10px 12px;
  border-radius: 12px;
  background: #FFF0F1;
  border: 1px solid rgba(180, 35, 46, 0.28);
  color: #B4232E;
  font-size: 13px;
}

.cp-reauth-footer {
  padding: 16px 24px calc(16px + env(safe-area-inset-bottom, 0px));
  border-top: 1px solid var(--cp-border, #E3EAF0);
  background: var(--cp-surface, #FFFFFF);
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 10px;
  flex-shrink: 0;
}

@media (max-width: 1023px) {
  .cp-modal-close-btn,
  .cp-reauth-footer .cp-btn {
    min-width: 40px;
    min-height: 40px;
  }
}

@media (max-width: 767px) {
  .cp-reauth-header {
    padding: 16px 18px 14px;
  }

  .cp-reauth-body {
    padding: 18px;
  }

  .cp-reauth-footer {
    padding: 14px 18px max(18px, env(safe-area-inset-bottom, 0px));
  }

  .cp-modal-close-btn,
  .cp-reauth-footer .cp-btn {
    min-width: 44px;
    min-height: 44px;
  }
}
</style>
