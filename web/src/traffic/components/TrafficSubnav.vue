<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRoute } from 'vue-router'
import { useAuthStore } from '@/shell/authStore'

const route = useRoute()
const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)
const navRef = ref<HTMLElement | null>(null)

const items = computed(() => {
  const list = [
    { to: '/traffic', label: '流量总览与趋势', exact: true },
  ]
  if (isAdmin.value) {
    list.push({ to: '/traffic/pools', label: 'AWS 共享流量池', exact: false })
  }
  list.push(
    { to: '/traffic/rules', label: '多级流量策略', exact: true },
    { to: '/traffic/breakers', label: '熔断锁管理', exact: true },
    { to: '/traffic/countdowns', label: '待销毁倒计时', exact: true },
  )
  return list
})

function isActive(item: { to: string; exact: boolean }): boolean {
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
    aria-label="流量管理子导航"
    @keydown="handleKeydown"
  >
    <RouterLink
      v-for="item in items"
      :key="item.to"
      :to="item.to"
      class="cp-tab-underline"
      :class="{ 'is-active': isActive(item) }"
      :aria-current="isActive(item) ? 'page' : undefined"
    >
      {{ item.label }}
    </RouterLink>
  </nav>
</template>
