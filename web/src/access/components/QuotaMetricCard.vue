<script setup lang="ts">
import { computed } from 'vue'
import type { ApiSchemas } from '@/api/client'
import CpIcon, { type CpIconName } from '@/components/CpIcon.vue'
import { formatBytes, formatUtcDateTime } from '../helpers'

const props = withDefaults(
  defineProps<{
    title: string
    metric?: ApiSchemas['QuotaMetric'] | null
    isBytes?: boolean
    resetHint?: string
    icon?: CpIconName
    unavailable?: boolean
  }>(),
  {
    metric: null,
    isBytes: false,
    resetHint: undefined,
    icon: 'cpu',
    unavailable: false,
  },
)

const isUnavailable = computed(() => props.unavailable || !props.metric)

const isUnlimited = computed(
  () => !isUnavailable.value && (props.metric?.limit === null || props.metric?.limit === undefined),
)

const isExhausted = computed(() => {
  if (isUnavailable.value || isUnlimited.value || !props.metric) return false
  const limit = props.metric.limit
  const remaining = props.metric.remaining
  if (limit !== null && limit !== undefined && limit <= 0) return true
  if (remaining !== null && remaining !== undefined && remaining <= 0) return true
  if (limit !== null && limit !== undefined && props.metric.used + props.metric.reserved >= limit) return true
  return false
})

const fmt = (val: number | null | undefined, nilLabel = '无限制') => {
  if (val === null || val === undefined) return nilLabel
  return props.isBytes ? formatBytes(val) : String(val)
}

const totalPct = computed(() => {
  if (!props.metric || props.metric.limit === null || props.metric.limit === undefined) return 0
  if (props.metric.limit <= 0) {
    return 100
  }
  return Math.min(100, Math.round(((props.metric.used + props.metric.reserved) / props.metric.limit) * 100))
})

const usedPct = computed(() => {
  if (!props.metric || props.metric.limit === null || props.metric.limit === undefined) return 0
  if (props.metric.limit <= 0) return props.metric.used > 0 ? 100 : 0
  return Math.min(100, Math.round((props.metric.used / props.metric.limit) * 100))
})

const reservedPct = computed(() => {
  if (!props.metric || props.metric.limit === null || props.metric.limit === undefined) return 0
  if (props.metric.limit <= 0) return props.metric.reserved > 0 ? Math.max(0, 100 - usedPct.value) : 0
  const raw = Math.round((props.metric.reserved / props.metric.limit) * 100)
  return Math.min(Math.max(0, 100 - usedPct.value), Math.max(0, raw))
})

const limitBadge = computed(() => {
  if (isUnavailable.value) {
    return { label: '数据不可用', cls: 'cp-badge cp-badge-warning' }
  }
  if (isUnlimited.value) {
    return { label: '上限：无限制', cls: 'cp-badge cp-badge-primary' }
  }
  if (isExhausted.value) {
    return { label: `已耗尽 · 上限 ${fmt(props.metric?.limit)}`, cls: 'cp-badge cp-badge-danger' }
  }
  const cls =
    totalPct.value >= 95
      ? 'cp-badge cp-badge-danger'
      : totalPct.value >= 80
        ? 'cp-badge cp-badge-warning'
        : 'cp-badge cp-badge-primary'
  return { label: `上限：${fmt(props.metric?.limit)}`, cls }
})

const usedFillClass = computed(() => {
  if (isExhausted.value || totalPct.value >= 95) return 'cp-quota-seg-used is-danger'
  if (totalPct.value >= 80) return 'cp-quota-seg-used is-warn'
  return 'cp-quota-seg-used'
})
</script>

<template>
  <article
    class="cp-card-compact cp-quota-card"
    :class="{ 'is-exhausted': isExhausted }"
    :data-testid="`quota-card-${title}`"
  >
    <div class="cp-quota-top">
      <div class="cp-quota-head-left">
        <span class="cp-quota-icon-box" aria-hidden="true">
          <CpIcon :name="icon" :size="18" />
        </span>
        <h3 class="cp-quota-title">{{ title }}</h3>
      </div>
      <span
        :class="limitBadge.cls"
        class="cp-num"
        :data-testid="isUnlimited ? 'quota-unlimited-badge' : isUnavailable ? 'quota-unavailable-badge' : 'quota-limit-badge'"
      >
        {{ limitBadge.label }}
      </span>
    </div>

    <div
      v-if="isUnavailable"
      class="cp-quota-unavailable-bar"
      role="status"
      data-testid="quota-unavailable-state"
    >
      暂无法获取该项配额数据，不以 0 代替上限
    </div>

    <div
      v-else-if="isUnlimited"
      class="cp-quota-unlimited-bar"
      data-testid="quota-unlimited-state"
    >
      <span>已启用无上限配额（Unlimited），当前仅记录已用与预留计数</span>
    </div>

    <div v-else class="cp-quota-bar-section">
      <div
        class="cp-progress-track cp-quota-segmented-track"
        role="progressbar"
        :aria-label="`${title} 已占用 ${totalPct}%`"
        :aria-valuenow="totalPct"
        aria-valuemin="0"
        aria-valuemax="100"
      >
        <div
          v-if="usedPct > 0"
          :class="usedFillClass"
          :style="{ width: `${usedPct}%` }"
          data-testid="quota-bar-used"
        />
        <div
          v-if="reservedPct > 0"
          class="cp-quota-seg-reserved"
          :style="{ width: `${reservedPct}%` }"
          data-testid="quota-bar-reserved"
        />
        <div
          v-if="isExhausted && usedPct === 0 && reservedPct === 0"
          class="cp-quota-seg-used is-danger"
          style="width: 100%"
          data-testid="quota-bar-exhausted"
        />
      </div>
      <div
        v-if="isExhausted"
        class="cp-quota-exhausted-bar"
        role="status"
        data-testid="quota-exhausted-state"
      >
        已耗尽：当前剩余可用配额为 0
      </div>
      <div class="cp-quota-bar-legend">
        <span class="cp-quota-legend-item">
          <span class="cp-legend-dot cp-legend-used" aria-hidden="true" />
          已用 {{ usedPct }}%
        </span>
        <span class="cp-quota-legend-item">
          <span class="cp-legend-dot cp-legend-reserved" aria-hidden="true" />
          预留 {{ reservedPct }}%
        </span>
        <span class="cp-quota-legend-item cp-num">合计 {{ totalPct }}%</span>
      </div>
    </div>

    <dl class="cp-quota-stats">
      <div class="cp-quota-stat-cell">
        <dt>已用 (used)</dt>
        <dd class="cp-num" data-testid="quota-used">
          {{ isUnavailable ? '不可用' : fmt(metric?.used, '0') }}
        </dd>
      </div>
      <div class="cp-quota-stat-cell">
        <dt>预留 (reserved)</dt>
        <dd class="cp-num" data-testid="quota-reserved">
          {{ isUnavailable ? '不可用' : fmt(metric?.reserved, '0') }}
        </dd>
      </div>
      <div class="cp-quota-stat-cell">
        <dt>剩余 (remaining)</dt>
        <dd class="cp-num" data-testid="quota-remaining">
          {{ isUnavailable ? '不可用' : fmt(metric?.remaining) }}
        </dd>
      </div>
    </dl>

    <p class="cp-quota-reset cp-num" data-testid="quota-reset">
      重置时间 (UTC)：{{
        isUnavailable
          ? '不可用'
          : metric?.reset_at
            ? formatUtcDateTime(metric.reset_at)
            : resetHint || '存量名额（释放后恢复）'
      }}
    </p>
  </article>
</template>

<style scoped>
.cp-quota-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.cp-quota-card.is-exhausted {
  border-color: rgba(180, 35, 46, 0.35);
}

.cp-quota-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.cp-quota-head-left {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.cp-quota-icon-box {
  width: 34px;
  height: 34px;
  border-radius: 10px;
  background: var(--cp-primary-bg);
  color: var(--cp-primary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.cp-quota-title {
  margin: 0;
  font-size: 15px;
  line-height: 22px;
  font-weight: 700;
  color: var(--cp-text);
}

.cp-quota-bar-section {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.cp-quota-segmented-track {
  display: flex;
  align-items: stretch;
}

.cp-quota-seg-used {
  height: 100%;
  background: var(--cp-chart-in);
  transition: width 220ms var(--cp-ease-enter);
}

.cp-quota-seg-used.is-warn {
  background: var(--cp-warning-graphic);
}

.cp-quota-seg-used.is-danger {
  background: var(--cp-danger);
}

.cp-quota-seg-reserved {
  height: 100%;
  background: repeating-linear-gradient(
    -45deg,
    var(--cp-chart-out),
    var(--cp-chart-out) 4px,
    rgba(133, 133, 255, 0.55) 4px,
    rgba(133, 133, 255, 0.55) 8px
  );
  transition: width 220ms var(--cp-ease-enter);
}

.cp-quota-bar-legend {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
  color: var(--cp-text-muted);
}

.cp-quota-legend-item {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.cp-legend-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
}

.cp-legend-used {
  background: var(--cp-chart-in);
}

.cp-legend-reserved {
  background: var(--cp-chart-out);
}

.cp-quota-unavailable-bar,
.cp-quota-unlimited-bar {
  padding: 8px 12px;
  border-radius: 10px;
  background: var(--cp-surface-muted);
  border: 1px dashed var(--cp-border-decor);
  font-size: 12px;
  color: var(--cp-text-muted);
}

.cp-quota-exhausted-bar {
  padding: 6px 10px;
  border-radius: 8px;
  background: var(--cp-danger-bg, #fff0f1);
  border: 1px solid rgba(180, 35, 46, 0.28);
  font-size: 12px;
  font-weight: 600;
  color: var(--cp-danger, #b4232e);
}

.cp-quota-stats {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--cp-radius-sm);
  background: var(--cp-surface-muted);
}

.cp-quota-stat-cell dt {
  font-size: 11px;
  color: var(--cp-text-muted);
}

.cp-quota-stat-cell dd {
  margin: 2px 0 0;
  font-size: 15px;
  font-weight: 700;
  color: var(--cp-text);
}

.cp-quota-reset {
  margin: 0;
  font-size: 12px;
  color: var(--cp-text-muted);
}

@media (max-width: 767px) {
  .cp-quota-stats {
    grid-template-columns: minmax(0, 1fr);
    gap: 6px;
  }

  .cp-quota-stat-cell {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
  }
}
</style>
