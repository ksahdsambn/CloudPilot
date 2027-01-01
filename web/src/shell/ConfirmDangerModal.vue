<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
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

const dialogRef = ref<HTMLElement | null>(null)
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

function handleKeydown(event: KeyboardEvent) {
  if (!props.open) return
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
  async (isOpen) => {
    if (isOpen) {
      previousFocus.value = document.activeElement as HTMLElement | null
      resetState()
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
    class="cp-modal-backdrop"
    data-testid="confirm-modal-backdrop"
    @click.self="emit('close')"
  >
    <div
      ref="dialogRef"
      class="cp-modal-dialog"
      :class="isRemoveMonitoring ? 'cp-modal-caution' : 'cp-modal-danger'"
      role="dialog"
      aria-modal="true"
      aria-labelledby="cp-confirm-modal-title"
      aria-describedby="cp-confirm-modal-desc"
      :data-mode="mode"
      data-testid="confirm-danger-modal"
    >
      <header class="cp-modal-header">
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
.cp-modal-caution {
  border-top: 4px solid var(--cp-warning-border);
}
.cp-modal-danger {
  border-top: 4px solid var(--cp-danger-border);
}
.cp-modal-header {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 8px;
  margin-bottom: 12px;
}
.cp-modal-title {
  margin: 0;
  font-size: 18px;
}
.cp-modal-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.cp-resource-meta {
  margin: 0;
  padding: 10px 12px;
  background: var(--cp-surface-muted);
  border-radius: var(--cp-radius-sm);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.cp-meta-row {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
}
.cp-meta-row dt {
  color: var(--cp-text-muted);
  font-weight: 500;
}
.cp-meta-row dd {
  margin: 0;
  word-break: break-all;
}
.cp-notice {
  padding: 10px 12px;
  border-radius: var(--cp-radius-sm);
  font-size: 13px;
}
.cp-notice p {
  margin: 4px 0 0;
}
.cp-notice-caution {
  background: var(--cp-warning-bg);
  border: 1px solid var(--cp-warning-border);
  color: var(--cp-warning);
}
.cp-notice-danger {
  background: var(--cp-danger-bg);
  border: 1px solid var(--cp-danger-border);
  color: var(--cp-danger);
}
.cp-billing-note {
  font-weight: 600;
}
.cp-option-group {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.cp-option-title {
  margin: 0 0 2px;
  font-weight: 600;
  font-size: 13px;
}
.cp-check-label {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
}
.cp-blocker-alert {
  padding: 10px 12px;
  border-radius: var(--cp-radius-sm);
  background: var(--cp-danger-bg);
  border: 1px solid var(--cp-danger-border);
  color: var(--cp-danger);
  font-weight: 600;
  font-size: 13px;
}
.cp-reauth-required-box {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--cp-radius-sm);
  background: var(--cp-warning-bg);
  border: 1px solid var(--cp-warning-border);
  color: var(--cp-warning);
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
}
.cp-modal-footer {
  margin-top: 16px;
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 8px;
}
</style>
