<script setup lang="ts">
const items = [
  { to: '/automation/schedules', label: '定时与到期策略', testid: 'subnav-schedules' },
  { to: '/automation/snapshot-policies', label: '自动快照策略', testid: 'subnav-snapshot-policies' },
  { to: '/automation/ip-rotation', label: '自动换 IP 策略', testid: 'subnav-ip-rotation' },
  { to: '/automation/locks', label: '人工停机与维护锁', testid: 'subnav-locks' },
  { to: '/automation/jobs', label: '持久化任务队列', testid: 'subnav-jobs' },
] as const
</script>

<template>
  <nav class="cp-auto-subnav" aria-label="自动化子模块导航">
    <RouterLink
      v-for="item in items"
      :key="item.to"
      :to="item.to"
      class="cp-auto-tab"
      :data-testid="item.testid"
    >
      {{ item.label }}
    </RouterLink>
  </nav>
</template>
