<script setup lang="ts">
import { computed } from 'vue'
import { useAuthStore } from '@/shell/authStore'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)
</script>

<template>
  <nav class="cp-traffic-nav" aria-label="流量管理子导航">
    <RouterLink class="cp-traffic-nav-link" to="/traffic">流量总览与趋势</RouterLink>
    <RouterLink v-if="isAdmin" class="cp-traffic-nav-link" to="/traffic/pools">
      AWS 共享流量池
    </RouterLink>
    <RouterLink class="cp-traffic-nav-link" to="/traffic/rules">多级流量策略</RouterLink>
    <RouterLink class="cp-traffic-nav-link" to="/traffic/breakers">熔断锁管理</RouterLink>
    <RouterLink class="cp-traffic-nav-link" to="/traffic/countdowns">待销毁倒计时</RouterLink>
  </nav>
</template>