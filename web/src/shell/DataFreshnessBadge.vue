<script setup lang="ts">
import { computed } from 'vue'
import CpIcon from '@/components/CpIcon.vue'

const props = withDefaults(
  defineProps<{
    updatedAt?: string | null
    label?: string
    staleMinutes?: number
    timezone?: string
  }>(),
  {
    updatedAt: null,
    label: '数据更新',
    staleMinutes: 15,
    timezone: undefined,
  },
)

const parsedMs = computed(() => {
  if (!props.updatedAt) return null
  const ms = Date.parse(props.updatedAt)
  return Number.isFinite(ms) ? ms : null
})

const isStale = computed(() => {
  if (parsedMs.value === null) return false
  return Date.now() - parsedMs.value > props.staleMinutes * 60 * 1000
})

const formattedTime = computed(() => {
  if (parsedMs.value === null) return '尚无采样'
  try {
    return new Intl.DateTimeFormat('zh-CN', {
      hour12: false,
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      ...(props.timezone ? { timeZone: props.timezone } : {}),
    }).format(new Date(parsedMs.value))
  } catch {
    return new Date(parsedMs.value).toLocaleTimeString('zh-CN', { hour12: false })
  }
})

const badgeClass = computed(() => {
  if (parsedMs.value === null) return 'cp-badge cp-freshness-badge cp-freshness-neutral'
  return isStale.value
    ? 'cp-badge cp-badge-warning cp-freshness-badge'
    : 'cp-badge cp-badge-success cp-freshness-badge'
})
</script>

<template>
  <span
    :class="badgeClass"
    :title="updatedAt ? `${label}时间：${updatedAt}` : '等待首次数据同步'"
    :aria-label="`${label}：${formattedTime}${isStale ? '（可能已过期）' : ''}`"
    data-testid="data-freshness-badge"
  >
    <CpIcon :name="isStale ? 'warning' : 'clock'" :size="13" />
    <span>{{ label }}：{{ formattedTime }}</span>
    <span v-if="isStale" class="cp-stale-tag">已超过 {{ staleMinutes }} 分钟</span>
  </span>
</template>

<style scoped>
.cp-freshness-badge {
  font-variant-numeric: tabular-nums;
  border-radius: 10px;
}

.cp-freshness-neutral {
  background: #EFF2F6;
  color: #374151;
  border-color: rgba(55, 65, 81, 0.16);
}

.cp-stale-tag {
  font-weight: 700;
}
</style>
