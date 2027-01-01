<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { ApiError } from '@/api/client'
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

const dialogRef = ref<HTMLElement | null>(null)
const previousFocus = ref<HTMLElement | null>(null)
const method = ref<ReauthMethod>('password')
const password = ref('')
const totpCode = ref('')
const submitting = ref(false)
const errorMessage = ref('')
const errorRequestId = ref('')

const canSubmit = computed(() => {
  if (submitting.value) return false
  if (method.value === 'password') return password.value.length > 0
  if (method.value === 'totp') return /^\d{6}$/.test(totpCode.value.trim())
  return true
})

function resetForm() {
  password.value = ''
  totpCode.value = ''
  errorMessage.value = ''
  errorRequestId.value = ''
  method.value = auth.state.user?.totp_enabled ? 'totp' : 'password'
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
  if (props.open === undefined) {
    auth.closeReauthModal(verified)
  }
  emit('close')
}

function handleKeydown(event: KeyboardEvent) {
  if (!isOpen.value) return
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
  async (openVal) => {
    if (openVal) {
      previousFocus.value = document.activeElement as HTMLElement | null
      resetForm()
      window.addEventListener('keydown', handleKeydown)
      await nextTick()
      const focusables = getFocusableElements()
      focusables[0]?.focus()
    } else {
      window.removeEventListener('keydown', handleKeydown)
      previousFocus.value?.focus?.()
    }
  },
  { immediate: true },
)

onBeforeUnmount(() => {
  window.removeEventListener('keydown', handleKeydown)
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
    class="cp-modal-backdrop"
    data-testid="reauth-modal-backdrop"
    @click.self="closeModal(false)"
  >
    <div
      ref="dialogRef"
      class="cp-modal-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="cp-reauth-title"
      aria-describedby="cp-reauth-desc"
      data-testid="reauth-prompt-modal"
    >
      <header class="cp-reauth-header">
        <span class="cp-badge cp-badge-primary">5 分钟安全重认证</span>
        <h2 id="cp-reauth-title" class="cp-reauth-title">验证身份以继续</h2>
      </header>

      <p id="cp-reauth-desc" class="cp-reauth-desc">
        操作说明：<strong>{{ displayActionLabel }}</strong>。验证通过后 5 分钟内有效，用于签发单次高危确认凭证。
      </p>

      <div class="cp-method-tabs" role="tablist" aria-label="选择重认证方式">
        <button
          type="button"
          role="tab"
          class="cp-btn cp-btn-sm"
          :class="{ 'cp-btn-primary': method === 'password' }"
          :aria-selected="method === 'password'"
          data-testid="reauth-tab-password"
          @click="method = 'password'"
        >
          账号密码
        </button>
        <button
          v-if="allowTotp"
          type="button"
          role="tab"
          class="cp-btn cp-btn-sm"
          :class="{ 'cp-btn-primary': method === 'totp' }"
          :aria-selected="method === 'totp'"
          data-testid="reauth-tab-totp"
          @click="method = 'totp'"
        >
          TOTP 口令
        </button>
        <button
          v-if="allowPasskey"
          type="button"
          role="tab"
          class="cp-btn cp-btn-sm"
          :class="{ 'cp-btn-primary': method === 'passkey' }"
          :aria-selected="method === 'passkey'"
          data-testid="reauth-tab-passkey"
          @click="method = 'passkey'"
        >
          Passkey
        </button>
      </div>

      <form class="cp-reauth-form" @submit.prevent="handleSubmit">
        <div v-if="method === 'password'" class="cp-field">
          <label for="cp-reauth-password">当前账户密码</label>
          <input
            id="cp-reauth-password"
            v-model="password"
            type="password"
            class="cp-input"
            autocomplete="current-password"
            :aria-invalid="Boolean(errorMessage)"
            aria-describedby="cp-reauth-error"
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
            aria-describedby="cp-reauth-error"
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
.cp-reauth-header {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 8px;
}
.cp-reauth-title {
  margin: 0;
  font-size: 18px;
}
.cp-reauth-desc {
  margin: 8px 0 12px;
  color: var(--cp-text-muted);
  font-size: 13px;
}
.cp-method-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 14px;
}
.cp-reauth-form {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.cp-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.cp-field label {
  font-weight: 600;
  font-size: 13px;
}
.cp-passkey-box {
  padding: 10px 12px;
  background: var(--cp-surface-muted);
  border-radius: var(--cp-radius-sm);
}
.cp-passkey-hint {
  margin: 0;
  font-size: 13px;
  color: var(--cp-text-muted);
}
.cp-reauth-error {
  padding: 8px 12px;
  border-radius: var(--cp-radius-sm);
  background: var(--cp-danger-bg);
  border: 1px solid var(--cp-danger-border);
  color: var(--cp-danger);
  font-size: 13px;
}
.cp-reauth-footer {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 4px;
}
</style>
