<script setup lang="ts">
import { ref } from 'vue'
import { useRoute } from 'vue-router'

const route = useRoute()
const navRef = ref<HTMLElement | null>(null)

const tabs = [
  { path: '/notifications/channels', label: '通知渠道配置', testId: 'notif-tab-channels' },
  { path: '/notifications/rules', label: '事件订阅与免打扰', testId: 'notif-tab-rules' },
  { path: '/notifications/digest', label: '每日摘要 (日报)', testId: 'notif-tab-digest' },
  { path: '/notifications/history', label: '告警事件与投递回执', testId: 'notif-tab-history' },
]

function isActive(path: string): boolean {
  return route.path === path
}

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
    aria-label="通知中心子导航"
    data-testid="notifications-subnav"
    @keydown="handleKeydown"
  >
    <RouterLink
      v-for="tab in tabs"
      :key="tab.path"
      :to="tab.path"
      class="cp-tab-underline"
      :class="{ active: isActive(tab.path), 'is-active': isActive(tab.path) }"
      :aria-current="isActive(tab.path) ? 'page' : undefined"
      :data-testid="tab.testId"
    >
      {{ tab.label }}
    </RouterLink>
  </nav>
</template>
