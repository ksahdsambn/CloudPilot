<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    collapsed?: boolean
    size?: 'sm' | 'md' | 'lg'
  }>(),
  {
    collapsed: false,
    size: 'md',
  },
)

const metrics = computed(() => {
  if (props.size === 'sm') {
    return { w: 34, h: 22, fontSize: 20, gap: 8 }
  }
  if (props.size === 'lg') {
    return { w: 52, h: 33, fontSize: 30, gap: 12 }
  }
  return { w: 44, h: 28, fontSize: 26, gap: 10 }
})
</script>

<template>
  <span
    class="cp-brand-mark"
    :class="[`cp-brand-mark--${size}`, { 'is-collapsed': collapsed }]"
    :style="{ gap: `${metrics.gap}px` }"
  >
    <svg
      class="cp-brand-wing"
      :width="metrics.w"
      :height="metrics.h"
      viewBox="0 0 44 28"
      fill="none"
      aria-hidden="true"
    >
      <!-- Left folded emerald wing -->
      <path
        d="M3.2 4.5C2.5 3.1 3.7 1.6 5.2 2.1L20.8 7.5C21.6 7.8 22.1 8.5 22.1 9.4V25.2C22.1 26.5 20.5 27.1 19.6 26.1L12.1 18.2L3.2 4.5Z"
        fill="#004D40"
      />
      <!-- Right bright mint folded wing -->
      <path
        d="M40.8 4.5C41.5 3.1 40.3 1.6 38.8 2.1L22.6 7.7C21.8 8.0 21.3 8.8 21.3 9.7V25.2C21.3 26.5 22.9 27.1 23.8 26.1L31.9 18.2L40.8 4.5Z"
        fill="#22C993"
      />
      <!-- Inner highlight crease -->
      <path
        d="M22.1 9.2L31.9 18.2L23.8 26.1C22.9 27.1 21.3 26.5 21.3 25.2V9.7C21.3 9.5 21.6 9.1 22.1 9.2Z"
        fill="#009E74"
        fill-opacity="0.45"
      />
    </svg>
    <span
      v-if="!collapsed"
      class="cp-brand-wordmark"
      :style="{ fontSize: `${metrics.fontSize}px` }"
    >
      CloudPilot
    </span>
  </span>
</template>

<style scoped>
.cp-brand-mark {
  display: inline-flex;
  align-items: center;
  user-select: none;
  line-height: 1;
  min-width: 0;
}

.cp-brand-wing {
  flex-shrink: 0;
  display: block;
}

.cp-brand-wordmark {
  font-weight: 800;
  letter-spacing: -0.03em;
  color: var(--cp-text, #080b0d);
  white-space: nowrap;
}
</style>
