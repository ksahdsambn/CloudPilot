<script setup lang="ts">
import { useRoute } from 'vue-router'

const route = useRoute()

const tabs = [
  { path: '/notifications/channels', label: '通知渠道配置', testId: 'notif-tab-channels' },
  { path: '/notifications/rules', label: '事件订阅与免打扰', testId: 'notif-tab-rules' },
  { path: '/notifications/digest', label: '每日摘要 (日报)', testId: 'notif-tab-digest' },
  { path: '/notifications/history', label: '告警事件与投递回执', testId: 'notif-tab-history' },
]
</script>

<template>
  <nav class="cp-int-tabs" aria-label="通知中心子导航" data-testid="notifications-subnav">
    <RouterLink
      v-for="tab in tabs"
      :key="tab.path"
      :to="tab.path"
      class="cp-int-tab"
      :class="{ active: route.path === tab.path }"
      :data-testid="tab.testId"
    >
      {{ tab.label }}
    </RouterLink>
  </nav>
</template>
