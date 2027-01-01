<script setup lang="ts">
import { computed } from 'vue'
import type { ApiSchemas } from '@/api/client'
import { formatBytes, formatUtcDateTime } from '../helpers'

const props = withDefaults(
  defineProps<{
    title: string
    metric: ApiSchemas['QuotaMetric']
    isBytes?: boolean
    resetHint?: string
  }>(),
  {
    isBytes: false,
    resetHint: undefined,
  },
)

const fmt = (val: number | null | undefined) => {
  if (val === null || val === undefined) return '无限制'
  return props.isBytes ? formatBytes(val) : String(val)
}

const pct = computed(() => {
  if (props.metric.limit === null || props.metric.limit <= 0) return 0
  return Math.min(100, Math.round(((props.metric.used + props.metric.reserved) / props.metric.limit) * 100))
})

const fillClass = computed(() => {
  if (pct.value >= 95) return 'cp-progress-fill danger'
  if (pct.value >= 80) return 'cp-progress-fill warn'
  return 'cp-progress-fill'
})
</script>

<template>
  <article class="cp-card cp-quota-card">
    <div class="cp-quota-top">
      <h3 class="cp-quota-title">{{ title }}</h3>
      <span class="cp-badge" :class="pct >= 95 ? 'cp-badge-danger' : pct >= 80 ? 'cp-badge-warning' : 'cp-badge-primary'">
        上限：{{ fmt(metric.limit) }}
      </span>
    </div>
    <div v-if="metric.limit !== null" class="cp-progress-track" :aria-label="`${title} 已占用 ${pct}%`">
      <div :class="fillClass" :style="{ width: `${pct}%` }" />
    </div>
    <dl class="cp-quota-stats">
      <div>
        <dt>已用 (used)</dt>
        <dd data-testid="quota-used">{{ fmt(metric.used) }}</dd>
      </div>
      <div>
        <dt>预留 (reserved)</dt>
        <dd data-testid="quota-reserved">{{ fmt(metric.reserved) }}</dd>
      </div>
      <div>
        <dt>剩余 (remaining)</dt>
        <dd data-testid="quota-remaining">{{ fmt(metric.remaining) }}</dd>
      </div>
    </dl>
    <p class="cp-quota-reset" data-testid="quota-reset">
      重置时间 (UTC)：{{ metric.reset_at ? formatUtcDateTime(metric.reset_at) : (resetHint || '存量名额（释放后恢复）') }}
    </p>
  </article>
</template>

<style scoped>
.cp-quota-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.cp-quota-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.cp-quota-title {
  margin: 0;
  font-size: 14px;
}
.cp-quota-stats {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
  margin: 0;
}
.cp-quota-stats dt {
  font-size: 11px;
  color: var(--cp-text-muted);
}
.cp-quota-stats dd {
  margin: 2px 0 0;
  font-size: 14px;
  font-weight: 600;
}
.cp-quota-reset {
  margin: 0;
  font-size: 12px;
  color: var(--cp-text-muted);
}
</style>
