<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRoute } from 'vue-router'
import { useAuthStore } from '@/shell/authStore'

const route = useRoute()
const auth = useAuthStore()
const navRef = ref<HTMLElement | null>(null)

const showProvidersTab = computed(() => !auth.isReadonly.value)

const tabs = computed(() => {
  const list = [
    { path: '/dns/zones', label: '授权域名与配额', testId: 'dns-tab-zones' },
    { path: '/dns/bindings', label: 'DDNS 绑定列表', testId: 'dns-tab-bindings' },
  ]
  if (showProvidersTab.value) {
    list.unshift({ path: '/dns/providers', label: 'DNS 服务商适配器', testId: 'dns-tab-providers' })
  }
  return list
})

function isActive(path: string): boolean {
  return route.path === path || (path === '/dns/bindings' && route.path.startsWith('/dns/bindings/'))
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
    aria-label="DNS 管理子导航"
    data-testid="dns-subnav"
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
