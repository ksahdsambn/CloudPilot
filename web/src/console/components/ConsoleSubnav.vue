<script setup lang="ts">
import { ref } from 'vue'
import { useRoute } from 'vue-router'

export interface ConsoleSubnavTab {
  label: string
  to: string
}

withDefaults(
  defineProps<{
    tabs: readonly ConsoleSubnavTab[]
    ariaLabel?: string
  }>(),
  {
    ariaLabel: '子导航',
  },
)

const route = useRoute()
const navRef = ref<HTMLElement | null>(null)

function handleKeydown(event: KeyboardEvent): void {
  const links = Array.from(navRef.value?.querySelectorAll<HTMLAnchorElement>('a.cp-tab-underline') ?? [])
  if (links.length === 0) return
  const currentIndex = links.findIndex((el) => el === document.activeElement)
  if (currentIndex < 0) return

  let nextIndex = -1
  if (event.key === 'ArrowRight') {
    nextIndex = (currentIndex + 1) % links.length
  } else if (event.key === 'ArrowLeft') {
    nextIndex = (currentIndex - 1 + links.length) % links.length
  } else if (event.key === 'Home') {
    nextIndex = 0
  } else if (event.key === 'End') {
    nextIndex = links.length - 1
  }
  if (nextIndex >= 0) {
    event.preventDefault()
    links[nextIndex]?.focus()
  }
}
</script>

<template>
  <nav
    ref="navRef"
    class="cp-tabs-underline"
    :aria-label="ariaLabel"
    @keydown="handleKeydown"
  >
    <RouterLink
      v-for="tab in tabs"
      :key="tab.to"
      :to="tab.to"
      class="cp-tab-underline"
      :class="{ 'is-active': route.path === tab.to }"
      :aria-current="route.path === tab.to ? 'page' : undefined"
    >
      {{ tab.label }}
    </RouterLink>
  </nav>
</template>
