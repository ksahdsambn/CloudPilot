<script setup lang="ts">
import SkeletonPage from './SkeletonPage.vue'
</script>

<template>
  <SkeletonPage
    title="页面不存在（404）"
    module-name="shell"
    route-path="*"
    summary="请求的页面或资源不存在，或超出当前授权可见范围（跨用户与越界资源统一返回 404）。"
    :roles="['super_admin', 'member', 'readonly']"
  >
    <div class="cp-btn-row">
      <RouterLink to="/overview" class="cp-btn cp-btn-primary">返回总览</RouterLink>
      <RouterLink to="/search" class="cp-btn">前往全局搜索</RouterLink>
    </div>
  </SkeletonPage>
</template>

<style scoped>
.cp-btn-row {
  margin-top: 16px;
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}
</style>
