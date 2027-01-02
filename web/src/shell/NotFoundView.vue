<script setup lang="ts">
import { computed } from 'vue'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from './authStore'

const auth = useAuthStore()
const isAuthenticated = computed(() => auth.isAuthenticated.value)
</script>

<template>
  <section class="cp-status-page" aria-labelledby="cp-notfound-title" data-testid="not-found-view">
    <div class="cp-status-card">
      <div class="cp-status-icon cp-status-icon-neutral" aria-hidden="true">
        <CpIcon name="warning" :size="28" />
      </div>
      <span class="cp-status-code">404 · 页面不存在</span>
      <h1 id="cp-notfound-title" class="cp-status-title">无法找到请求的内容</h1>
      <p class="cp-status-summary">
        请求的页面或资源不存在，或超出当前授权可见范围（跨用户与越界资源统一返回 404）。
      </p>
      <div v-if="isAuthenticated" class="cp-status-actions">
        <RouterLink to="/overview" class="cp-btn cp-btn-primary">返回总览</RouterLink>
        <RouterLink to="/search" class="cp-btn">前往全局搜索</RouterLink>
      </div>
      <div v-else class="cp-status-actions">
        <RouterLink to="/login" class="cp-btn cp-btn-primary">前往登录</RouterLink>
      </div>
    </div>
  </section>
</template>

<style scoped>
.cp-status-page {
  min-height: 60vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px 16px;
}

.cp-status-card {
  width: 100%;
  max-width: 520px;
  background: var(--cp-surface, #FFFFFF);
  border: 1px solid var(--cp-border, #E3EAF0);
  border-radius: var(--cp-radius, 18px);
  box-shadow: var(--cp-shadow-card, 0 3px 8px rgba(22, 48, 69, 0.07), 0 1px 2px rgba(22, 48, 69, 0.04));
  padding: 36px 28px;
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
}

.cp-status-icon {
  width: 58px;
  height: 58px;
  border-radius: 16px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  margin-bottom: 4px;
}

.cp-status-icon-neutral {
  background: var(--cp-surface-muted, #F4F6F9);
  color: var(--cp-text-secondary, #303B50);
}

.cp-status-code {
  display: inline-flex;
  align-items: center;
  padding: 3px 10px;
  border-radius: 999px;
  background: #EFF2F6;
  color: #374151;
  font-size: 12px;
  font-weight: 700;
}

.cp-status-title {
  margin: 0;
  font-size: 24px;
  line-height: 32px;
  font-weight: 700;
  color: var(--cp-text, #080B0D);
}

.cp-status-summary {
  margin: 0;
  font-size: 14px;
  line-height: 22px;
  color: var(--cp-text-muted, #526176);
}

.cp-status-actions {
  margin-top: 10px;
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 10px;
}
</style>
