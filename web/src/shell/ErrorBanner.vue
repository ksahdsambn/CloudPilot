<script setup lang="ts">
import { computed } from 'vue'
import type { ApiError } from '@/api/client'

const props = withDefaults(
  defineProps<{
    error: ApiError | null
    allowRetry?: boolean
    retrying?: boolean
  }>(),
  {
    allowRetry: false,
    retrying: false,
  },
)

const emit = defineEmits<{
  dismiss: []
  retry: []
}>()

const showRetry = computed(() => Boolean(props.error && (props.error.retryable || props.allowRetry)))
</script>

<template>
  <div
    v-if="error"
    class="cp-error-banner"
    role="alert"
    aria-live="assertive"
    data-testid="global-error-banner"
  >
    <div class="cp-error-content">
      <strong class="cp-error-title">
        <span aria-hidden="true">⚠</span>
        操作失败（{{ error.code }}）
      </strong>
      <p class="cp-error-message">{{ error.message }}</p>
      <p class="cp-error-meta">
        <span v-if="error.requestId" data-testid="error-request-id">
          Request ID：<code>{{ error.requestId }}</code>
        </span>
        <span v-if="error.retryAfterSeconds" data-testid="error-retry-after">
          {{ error.requestId ? ' · ' : '' }}请在 {{ error.retryAfterSeconds }} 秒后重试
        </span>
      </p>
    </div>
    <div class="cp-error-actions">
      <button
        v-if="showRetry"
        type="button"
        class="cp-btn cp-btn-sm cp-btn-primary"
        data-testid="error-retry-btn"
        :disabled="retrying"
        :aria-busy="retrying"
        @click="emit('retry')"
      >
        {{ retrying ? '重试中…' : '重试' }}
      </button>
      <button
        type="button"
        class="cp-btn cp-btn-sm"
        data-testid="error-dismiss-btn"
        aria-label="关闭错误提示"
        @click="emit('dismiss')"
      >
        关闭
      </button>
    </div>
  </div>
</template>

<style scoped>
.cp-error-banner {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  padding: 12px 16px;
  margin-bottom: 16px;
  background: var(--cp-danger-bg);
  border: 1px solid var(--cp-danger-border);
  border-radius: var(--cp-radius);
  color: var(--cp-danger);
}
.cp-error-content {
  flex: 1;
  min-width: 200px;
}
.cp-error-title {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 4px;
}
.cp-error-message,
.cp-error-meta {
  margin: 0;
  font-size: 13px;
}
.cp-error-meta {
  margin-top: 4px;
  color: var(--cp-text);
}
.cp-error-actions {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}
</style>
