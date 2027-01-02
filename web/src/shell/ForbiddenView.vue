<script setup lang="ts">
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from './authStore'
import { ROLE_LABELS } from './nav'

const auth = useAuthStore()
</script>

<template>
  <section class="cp-status-page" aria-labelledby="cp-forbidden-title" data-testid="forbidden-view">
    <div class="cp-status-card">
      <div class="cp-status-icon cp-status-icon-amber" aria-hidden="true">
        <CpIcon name="lock" :size="28" />
      </div>
      <span class="cp-status-code">403 · 权限受限</span>
      <h1 id="cp-forbidden-title" class="cp-status-title">无权访问此页面</h1>
      <p class="cp-status-summary">
        当前角色或权限范围不足，无法访问目标功能。前端导航控制仅用于改善体验，全部写操作与跨用户访问均由服务端与 PostgreSQL RLS 强制拦截。
      </p>
      <p v-if="auth.role.value" class="cp-status-role">
        当前登录角色：<strong>{{ ROLE_LABELS[auth.role.value] }}（{{ auth.role.value }}）</strong>
      </p>
      <div class="cp-status-actions">
        <RouterLink to="/overview" class="cp-btn cp-btn-primary">返回总览</RouterLink>
        <RouterLink to="/settings/quotas" class="cp-btn">查看我的配额与权限</RouterLink>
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

.cp-status-icon-amber {
  background: #FFF5DE;
  color: #8B4B00;
}

.cp-status-code {
  display: inline-flex;
  align-items: center;
  padding: 3px 10px;
  border-radius: 999px;
  background: #FFF5DE;
  color: #8B4B00;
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

.cp-status-role {
  margin: 2px 0 0;
  font-size: 13px;
  color: var(--cp-text-secondary, #303B50);
}

.cp-status-actions {
  margin-top: 10px;
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 10px;
}
</style>
