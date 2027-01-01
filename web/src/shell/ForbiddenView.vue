<script setup lang="ts">
import SkeletonPage from './SkeletonPage.vue'
import { useAuthStore } from './authStore'
import { ROLE_LABELS } from './nav'

const auth = useAuthStore()
</script>

<template>
  <SkeletonPage
    title="无权访问（403）"
    module-name="shell"
    route-path="/403"
    summary="当前角色或权限范围不足，无法访问目标页面。前端菜单控制仅用于改善体验，全部写操作与跨用户访问均由服务端与 PostgreSQL RLS 强制拦截。"
    :roles="['super_admin', 'member', 'readonly']"
  >
    <div class="cp-status-actions">
      <p v-if="auth.role.value" class="cp-current-role">
        当前登录角色：<strong>{{ ROLE_LABELS[auth.role.value] }}（{{ auth.role.value }}）</strong>
      </p>
      <div class="cp-btn-row">
        <RouterLink to="/overview" class="cp-btn cp-btn-primary">返回总览</RouterLink>
        <RouterLink to="/settings/quotas" class="cp-btn">查看我的配额与权限</RouterLink>
      </div>
    </div>
  </SkeletonPage>
</template>

<style scoped>
.cp-status-actions {
  margin-top: 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.cp-current-role {
  margin: 0;
  color: var(--cp-text-muted);
}
.cp-btn-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}
</style>
