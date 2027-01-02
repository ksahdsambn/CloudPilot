<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import CpIcon from '@/components/CpIcon.vue'
import { isReauthenticated } from './authStore'

export type DangerModalMode = 'remove_monitoring' | 'destroy' | 'high_risk'

export interface ConfirmDangerPayload {
  mode: DangerModalMode
  dnsPolicy: 'keep' | 'cleanup'
  createSnapshotFirst: boolean
  cleanupManagedDns: boolean
  cleanupStaticIp: boolean
  cleanupAttachedDisks: boolean
}

const props = withDefaults(
  defineProps<{
    open: boolean
    mode: DangerModalMode
    title?: string
    resourceName: string
    resourceArn?: string
    generation?: number | string
    impactSummary?: string
    billingNotice?: string
    protectionLocked?: boolean
    allowDestroy?: boolean
    requireConfirmText?: boolean
    expectedConfirmText?: string
    requiresReauth?: boolean
    reauthenticated?: boolean
    loading?: boolean
  }>(),
  {
    title: undefined,
    resourceArn: '',
    generation: undefined,
    impactSummary: '',
    billingNotice: '',
    protectionLocked: false,
    allowDestroy: true,
    requireConfirmText: undefined,
    expectedConfirmText: undefined,
    requiresReauth: undefined,
    reauthenticated: undefined,
    loading: false,
  },
)

const emit = defineEmits<{
  close: []
  confirm: [payload: ConfirmDangerPayload]
  'request-reauth': []
}>()

const backdropRef = ref<HTMLElement | null>(null)
const dialogRef = ref<HTMLElement | null>(null)
const cancelBtnRef = ref<HTMLButtonElement | null>(null)
const previousFocus = ref<HTMLElement | null>(null)
const confirmInput = ref('')
const dnsPolicy = ref<'keep' | 'cleanup'>('keep')
const createSnapshotFirst = ref(false)
const cleanupManagedDns = ref(true)
const cleanupStaticIp = ref(false)
const cleanupAttachedDisks = ref(false)

const isRemoveMonitoring = computed(() => props.mode === 'remove_monitoring')
const isDestroy = computed(() => props.mode === 'destroy')

const resolvedTitle = computed(() => {
  if (props.title) return props.title
  if (isRemoveMonitoring.value) return '移除面板监控（保留云端实例）'
  if (isDestroy.value) return '确认销毁云端实例（不可逆高危操作）'
  return '确认执行高危操作'
})

const effectiveRequireConfirmText = computed(() => {
  if (props.requireConfirmText !== undefined) return props.requireConfirmText
  return isDestroy.value
})

const targetConfirmText = computed(
  () => props.expectedConfirmText || props.resourceName || '确认销毁',
)

const effectiveRequiresReauth = computed(() => {
  if (props.requiresReauth !== undefined) return props.requiresReauth
  return !isRemoveMonitoring.value
})

const effectiveReauthenticated = computed(() => {
  if (props.reauthenticated !== undefined) return props.reauthenticated
  return isReauthenticated()
})

const destroyBlockedReason = computed(() => {
  if (!isDestroy.value) return ''
  if (props.protectionLocked) {
    return '实例当前已开启销毁保护锁（protection_locked=true），请先完成重认证并解除保护锁。'
  }
  if (!props.allowDestroy) {
    return '当前账号授权或实例策略禁止销毁操作（allow_destroy=false）。'
  }
  return ''
})

const confirmTextMatched = computed(() => {
  if (!effectiveRequireConfirmText.value) return true
  return confirmInput.value.trim() === targetConfirmText.value
})

const canSubmit = computed(() => {
  if (props.loading) return false
  if (destroyBlockedReason.value) return false
  if (effectiveRequiresReauth.value && !effectiveReauthenticated.value) return false
  return confirmTextMatched.value
})

function resetState() {
  confirmInput.value = ''
  dnsPolicy.value = 'keep'
  createSnapshotFirst.value = false
  cleanupManagedDns.value = true
  cleanupStaticIp.value = false
  cleanupAttachedDisks.value = false
}

function getFocusableElements(): HTMLElement[] {
  if (!dialogRef.value) return []
  const selector = [
    'button:not(:disabled)',
    'a[href]',
    'input:not(:disabled)',
    'select:not(:disabled)',
    'textarea:not(:disabled)',
    '[tabindex]:not([tabindex="-1"])',
  ].join(', ')
  return Array.from(dialogRef.value.querySelectorAll<HTMLElement>(selector))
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
  if (!props.open || !isTopmostModal()) return
  if (event.key === 'Escape') {
    event.preventDefault()
    emit('close')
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
  () => props.open,
  async (isOpen, wasOpen) => {
    if (isOpen) {
      previousFocus.value =
        typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null
      resetState()
      if (typeof window !== 'undefined') {
        window.addEventListener('keydown', handleKeydown)
      }
      await nextTick()
      if (cancelBtnRef.value) {
        cancelBtnRef.value.focus()
      } else {
        getFocusableElements()[0]?.focus()
      }
    } else {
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
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', handleKeydown)
  }
})

function handleConfirm() {
  if (!canSubmit.value) return
  emit('confirm', {
    mode: props.mode,
    dnsPolicy: dnsPolicy.value,
    createSnapshotFirst: createSnapshotFirst.value,
    cleanupManagedDns: cleanupManagedDns.value,
    cleanupStaticIp: cleanupStaticIp.value,
    cleanupAttachedDisks: cleanupAttachedDisks.value,
  })
}
</script>

<template>
  <div
    v-if="open"
    ref="backdropRef"
    class="cp-modal-backdrop cp-confirm-backdrop"
    data-testid="confirm-modal-backdrop"
    @click.self="emit('close')"
  >
    <div
      ref="dialogRef"
      class="cp-modal-dialog cp-confirm-dialog"
      :class="[
        isRemoveMonitoring ? 'cp-modal-caution' : 'cp-modal-danger',
        isDestroy ? 'cp-confirm-wide' : 'cp-confirm-compact',
      ]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="cp-confirm-modal-title"
      aria-describedby="cp-confirm-modal-desc"
      :data-mode="mode"
      data-testid="confirm-danger-modal"
    >
      <header class="cp-modal-header">
        <div class="cp-modal-head-text">
          <span
            class="cp-badge"
            :class="isRemoveMonitoring ? 'cp-badge-warning' : 'cp-badge-danger'"
            data-testid="confirm-mode-badge"
          >
            {{ isRemoveMonitoring ? '仅移除纳管（非销毁）' : '高危不可逆操作' }}
          </span>
          <h2 id="cp-confirm-modal-title" class="cp-modal-title">
            {{ resolvedTitle }}
          </h2>
        </div>
        <button
          type="button"
          class="cp-modal-close-btn"
          aria-label="关闭确认弹窗"
          @click="emit('close')"
        >
          <CpIcon name="close" :size="18" />
        </button>
      </header>

      <div id="cp-confirm-modal-desc" class="cp-modal-body">
        <dl class="cp-resource-meta">
          <div class="cp-meta-row">
            <dt>目标资源</dt>
            <dd><strong>{{ resourceName }}</strong></dd>
          </div>
          <div v-if="resourceArn" class="cp-meta-row">
            <dt>ARN</dt>
            <dd><code>{{ resourceArn }}</code></dd>
          </div>
          <div v-if="generation !== undefined" class="cp-meta-row">
            <dt>资源代次（generation）</dt>
            <dd><code>{{ generation }}</code></dd>
          </div>
        </dl>

        <div
          v-if="isRemoveMonitoring"
          class="cp-notice cp-notice-caution"
          data-testid="remove-monitoring-notice"
        >
          <strong>重要提示（不会关闭或删除云主机）：</strong>
          <p>
            仅移除面板纳管与自动化策略，按选择处理受管 DNS；<strong>AWS 实例仍将继续运行并产生云端费用</strong>。历史用量与费用账本及排除标记将被保留。
          </p>
        </div>

        <div
          v-else
          class="cp-notice cp-notice-danger"
          data-testid="danger-destroy-notice"
        >
          <strong>不可逆风险与计费说明：</strong>
          <p>
            {{
              impactSummary ||
                '执行后将永久删除目标云端资源或修改关键安全状态，操作不可撤销并写入高危审计日志。'
            }}
          </p>
          <p v-if="billingNotice" class="cp-billing-note">
            计费说明：{{ billingNotice }}
          </p>
        </div>

        <div v-if="isRemoveMonitoring" class="cp-option-group">
          <p class="cp-option-title">受管 DNS 处理方式：</p>
          <label class="cp-check-label">
            <input v-model="dnsPolicy" type="radio" name="dnsPolicy" value="keep" />
            <span>保留现有受管 DNS 记录</span>
          </label>
          <label class="cp-check-label">
            <input v-model="dnsPolicy" type="radio" name="dnsPolicy" value="cleanup" />
            <span>同步清理面板受管 DNS 记录</span>
          </label>
        </div>

        <div v-if="isDestroy" class="cp-option-group" data-testid="destroy-cleanup-options">
          <p class="cp-option-title">关联资源与前置保护确认：</p>
          <label class="cp-check-label">
            <input v-model="createSnapshotFirst" type="checkbox" />
            <span>销毁前先执行一次前置快照</span>
          </label>
          <label class="cp-check-label">
            <input v-model="cleanupManagedDns" type="checkbox" />
            <span>同时清理受管 DNS 记录</span>
          </label>
          <label class="cp-check-label">
            <input v-model="cleanupStaticIp" type="checkbox" />
            <span>同时释放关联静态 IPv4</span>
          </label>
          <label class="cp-check-label">
            <input v-model="cleanupAttachedDisks" type="checkbox" />
            <span>同时清理关联附加磁盘</span>
          </label>
        </div>

        <div v-if="destroyBlockedReason" class="cp-blocker-alert" role="alert" data-testid="destroy-blocked-alert">
          {{ destroyBlockedReason }}
        </div>

        <div
          v-if="effectiveRequiresReauth && !effectiveReauthenticated"
          class="cp-reauth-required-box"
          role="note"
          data-testid="reauth-required-notice"
        >
          <span>该高危操作需先完成 5 分钟安全重认证以签发单次确认凭证。</span>
          <button
            type="button"
            class="cp-btn cp-btn-sm cp-btn-primary"
            data-testid="trigger-reauth-btn"
            @click="emit('request-reauth')"
          >
            立即完成重认证
          </button>
        </div>

        <div v-if="effectiveRequireConfirmText" class="cp-confirm-input-wrap">
          <label for="cp-confirm-phrase" class="cp-confirm-label">
            请输入 <code>{{ targetConfirmText }}</code> 以确认操作：
          </label>
          <input
            id="cp-confirm-phrase"
            v-model="confirmInput"
            type="text"
            class="cp-input"
            autocomplete="off"
            :placeholder="targetConfirmText"
            data-testid="confirm-phrase-input"
          />
        </div>
      </div>

      <footer class="cp-modal-footer">
        <button
          ref="cancelBtnRef"
          type="button"
          class="cp-btn"
          data-testid="confirm-cancel-btn"
          @click="emit('close')"
        >
          取消
        </button>
        <button
          v-if="isRemoveMonitoring"
          type="button"
          class="cp-btn cp-btn-warning"
          :disabled="!canSubmit"
          data-testid="confirm-remove-monitoring-btn"
          @click="handleConfirm"
        >
          {{ loading ? '提交中…' : '确认移除监控' }}
        </button>
        <button
          v-else
          type="button"
          class="cp-btn cp-btn-danger"
          :disabled="!canSubmit"
          data-testid="confirm-danger-btn"
          @click="handleConfirm"
        >
          {{ loading ? '提交中…' : isDestroy ? '确认销毁实例' : '确认执行高危操作' }}
        </button>
      </footer>
    </div>
  </div>
</template>

<style scoped>
.cp-confirm-backdrop {
  position: fixed;
  inset: 0;
  z-index: 1000;
  background: var(--cp-backdrop, rgba(12, 31, 44, 0.36));
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
}

.cp-confirm-dialog {
  width: 100%;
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

.cp-confirm-compact {
  max-width: 480px;
}

.cp-confirm-wide {
  max-width: 560px;
}

.cp-modal-caution {
  border-top: 4px solid #FF9900;
}

.cp-modal-danger {
  border-top: 4px solid #B4232E;
}

.cp-modal-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 20px 24px 16px;
  border-bottom: 1px solid var(--cp-border, #E3EAF0);
  flex-shrink: 0;
}

.cp-modal-head-text {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 8px;
}

.cp-modal-title {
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

.cp-modal-body {
  padding: 24px;
  overflow-y: auto;
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.cp-resource-meta {
  margin: 0;
  padding: 12px 14px;
  background: var(--cp-surface-muted, #F4F6F9);
  border-radius: 12px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.cp-meta-row {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
  font-size: 13px;
}

.cp-meta-row dt {
  color: var(--cp-text-muted, #526176);
  font-weight: 500;
}

.cp-meta-row dd {
  margin: 0;
  color: var(--cp-text, #080B0D);
  word-break: break-all;
}

.cp-notice {
  padding: 12px 14px;
  border-radius: 12px;
  font-size: 13px;
  line-height: 20px;
}

.cp-notice p {
  margin: 4px 0 0;
}

.cp-notice-caution {
  background: #FFF5DE;
  border: 1px solid rgba(139, 75, 0, 0.28);
  color: #8B4B00;
}

.cp-notice-danger {
  background: #FFF0F1;
  border: 1px solid rgba(180, 35, 46, 0.28);
  color: #B4232E;
}

.cp-billing-note {
  font-weight: 600;
}

.cp-option-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.cp-option-title {
  margin: 0 0 2px;
  font-weight: 600;
  font-size: 13px;
  color: var(--cp-text, #080B0D);
}

.cp-check-label {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  font-size: 14px;
  color: var(--cp-text-secondary, #303B50);
}

.cp-blocker-alert {
  padding: 12px 14px;
  border-radius: 12px;
  background: #FFF0F1;
  border: 1px solid rgba(180, 35, 46, 0.28);
  color: #B4232E;
  font-weight: 600;
  font-size: 13px;
}

.cp-reauth-required-box {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 12px 14px;
  border-radius: 12px;
  background: #FFF5DE;
  border: 1px solid rgba(139, 75, 0, 0.28);
  color: #8B4B00;
  font-size: 13px;
}

.cp-confirm-input-wrap {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.cp-confirm-label {
  font-size: 13px;
  font-weight: 600;
  color: var(--cp-text, #080B0D);
}

.cp-modal-footer {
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
  .cp-modal-footer .cp-btn {
    min-width: 40px;
    min-height: 40px;
  }
}

@media (max-width: 767px) {
  .cp-modal-header {
    padding: 16px 18px 14px;
  }

  .cp-modal-body {
    padding: 18px;
  }

  .cp-modal-footer {
    padding: 14px 18px max(18px, env(safe-area-inset-bottom, 0px));
  }

  .cp-modal-close-btn,
  .cp-modal-footer .cp-btn {
    min-width: 44px;
    min-height: 44px;
  }
}
</style>
