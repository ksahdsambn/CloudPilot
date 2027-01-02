<script setup lang="ts">
import { ref } from 'vue'
import { useRoute } from 'vue-router'

const route = useRoute()
const navRef = ref<HTMLElement | null>(null)

const items = [
  { to: '/automation/schedules', label: '定时与到期策略', testid: 'subnav-schedules', exact: true },
  { to: '/automation/snapshot-policies', label: '自动快照策略', testid: 'subnav-snapshot-policies', exact: true },
  { to: '/automation/ip-rotation', label: '自动换 IP 策略', testid: 'subnav-ip-rotation', exact: true },
  { to: '/automation/locks', label: '人工停机与维护锁', testid: 'subnav-locks', exact: true },
  { to: '/automation/jobs', label: '持久化任务队列', testid: 'subnav-jobs', exact: false },
] as const

function isActive(item: (typeof items)[number]): boolean {
  if (item.exact) {
    return route.path === item.to
  }
  return route.path === item.to || route.path.startsWith(`${item.to}/`)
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
    aria-label="自动化子模块导航"
    @keydown="handleKeydown"
  >
    <RouterLink
      v-for="item in items"
      :key="item.to"
      :to="item.to"
      class="cp-tab-underline"
      :class="{ 'is-active': isActive(item) }"
      :aria-current="isActive(item) ? 'page' : undefined"
      :data-testid="item.testid"
    >
      {{ item.label }}
    </RouterLink>
  </nav>
</template>
