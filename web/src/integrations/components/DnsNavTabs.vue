<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { useAuthStore } from '@/shell/authStore'

const route = useRoute()
const auth = useAuthStore()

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
</script>

<template>
  <nav class="cp-int-tabs" aria-label="DNS 管理子导航" data-testid="dns-subnav">
    <RouterLink
      v-for="tab in tabs"
      :key="tab.path"
      :to="tab.path"
      class="cp-int-tab"
      :class="{ active: route.path === tab.path || (tab.path === '/dns/bindings' && route.path.startsWith('/dns/bindings/')) }"
      :data-testid="tab.testId"
    >
      {{ tab.label }}
    </RouterLink>
  </nav>
</template>
