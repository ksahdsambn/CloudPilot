<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    platform?: string
    blueprintId?: string
    size?: number
  }>(),
  {
    platform: '',
    blueprintId: '',
    size: 36,
  },
)

type OsKind = 'ubuntu' | 'debian' | 'windows' | 'linux'

const osKind = computed<OsKind>(() => {
  const hint = `${props.blueprintId ?? ''} ${props.platform ?? ''}`.toLowerCase()
  if (hint.includes('ubuntu')) return 'ubuntu'
  if (hint.includes('debian')) return 'debian'
  if (hint.includes('windows') || hint.includes('win_') || hint.includes('win-')) return 'windows'
  return 'linux'
})
</script>

<template>
  <span
    class="cp-os-icon"
    :style="{ width: `${size}px`, height: `${size}px` }"
    aria-hidden="true"
  >
    <!-- Ubuntu Circle-of-Friends -->
    <svg
      v-if="osKind === 'ubuntu'"
      :width="size"
      :height="size"
      viewBox="0 0 36 36"
      fill="none"
    >
      <circle cx="18" cy="18" r="10.2" stroke="#E95420" stroke-width="4.2" stroke-dasharray="16.5 4.8" stroke-dashoffset="2" />
      <circle cx="18" cy="6.2" r="3.1" fill="#E95420" stroke="#FFFFFF" stroke-width="1.2" />
      <circle cx="7.8" cy="23.9" r="3.1" fill="#E95420" stroke="#FFFFFF" stroke-width="1.2" />
      <circle cx="28.2" cy="23.9" r="3.1" fill="#E95420" stroke="#FFFFFF" stroke-width="1.2" />
    </svg>

    <!-- Debian Swirl -->
    <svg
      v-else-if="osKind === 'debian'"
      :width="size"
      :height="size"
      viewBox="0 0 36 36"
      fill="none"
    >
      <path
        d="M19.8 29.8c-6.8-1-11.6-6.9-10.7-13.5.7-5.1 4.9-9.1 10.1-9.3 4.6-.2 8.6 3.1 8.9 7.6.2 3.8-2.6 7-6.4 7.2-2.9.2-5.4-1.8-5.6-4.7-.2-2.2 1.5-4.1 3.7-4.2 1.6-.1 3 1.1 3 2.7"
        stroke="#D70A53"
        stroke-width="3.2"
        stroke-linecap="round"
      />
      <circle cx="19.5" cy="17.8" r="1.6" fill="#D70A53" />
    </svg>

    <!-- Windows 4-pane -->
    <svg
      v-else-if="osKind === 'windows'"
      :width="size"
      :height="size"
      viewBox="0 0 36 36"
      fill="none"
    >
      <rect x="6" y="6" width="10.8" height="10.8" rx="1.6" fill="#0078D4" />
      <rect x="19.2" y="6" width="10.8" height="10.8" rx="1.6" fill="#0EA5E9" />
      <rect x="6" y="19.2" width="10.8" height="10.8" rx="1.6" fill="#0EA5E9" />
      <rect x="19.2" y="19.2" width="10.8" height="10.8" rx="1.6" fill="#0078D4" />
    </svg>

    <!-- Generic Linux / Server fallback -->
    <svg
      v-else
      :width="size"
      :height="size"
      viewBox="0 0 36 36"
      fill="none"
    >
      <rect x="4" y="4" width="28" height="28" rx="8" fill="#EFF2F6" stroke="#D5DFE9" stroke-width="1.5" />
      <rect x="9" y="10" width="18" height="6.5" rx="1.6" stroke="#303B50" stroke-width="1.8" />
      <rect x="9" y="19.5" width="18" height="6.5" rx="1.6" stroke="#303B50" stroke-width="1.8" />
      <circle cx="12.5" cy="13.2" r="1" fill="#303B50" />
      <circle cx="12.5" cy="22.8" r="1" fill="#303B50" />
    </svg>
  </span>
</template>

<style scoped>
.cp-os-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.cp-os-icon svg {
  display: block;
}
</style>
