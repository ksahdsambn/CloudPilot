<script setup lang="ts">
import { computed } from 'vue'
import type { ApiError } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'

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
    <div class="cp-error-icon" aria-hidden="true">
      <CpIcon name="warning" :size="18" />
    </div>
    <div class="cp-error-content">
      <strong class="cp-error-title">
        操作失败（{{ error.code }}）
      </strong>
      <p class="cp-error-message">{{ error.message }}</p>
      <p v-if="error.requestId || error.retryAfterSeconds" class="cp-error-meta">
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
  padding: 14px 16px;
  margin-bottom: 18px;
  background: var(--cp-danger-bg, #FFF0F1);
  border: 1px solid rgba(180, 35, 46, 0.28);
  border-radius: var(--cp-radius-sm, 12px);
  color: var(--cp-danger, #B4232E);
}

.cp-error-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  border-radius: 8px;
  background: rgba(180, 35, 46, 0.1);
  color: var(--cp-danger, #B4232E);
  flex-shrink: 0;
  margin-top: 1px;
}

.cp-error-content {
  flex: 1;
  min-width: 200px;
}

.cp-error-title {
  display: block;
  font-size: 14px;
  font-weight: 700;
  margin-bottom: 3px;
}

.cp-error-message,
.cp-error-meta {
  margin: 0;
  font-size: 13px;
  line-height: 20px;
}

.cp-error-meta {
  margin-top: 4px;
  color: var(--cp-text-secondary, #303B50);
  font-variant-numeric: tabular-nums;
}

.cp-error-actions {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}
</style>
