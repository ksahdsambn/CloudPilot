<script setup lang="ts">
withDefaults(
  defineProps<{
    title: string
    moduleName: string
    routePath: string
    summary: string
    roles: readonly string[]
    loading?: boolean
  }>(),
  {
    loading: false,
  },
)
</script>

<template>
  <section class="cp-card" :aria-label="title" :aria-busy="loading">
    <header class="cp-page-head">
      <div>
        <span class="cp-badge">{{ moduleName }}</span>
        <h1 class="cp-page-title">{{ title }}</h1>
      </div>
      <code class="cp-route-tag">{{ routePath }}</code>
    </header>
    <p class="cp-page-summary">{{ summary }}</p>
    <p class="cp-page-roles">
      允许角色：<span class="cp-badge">{{ roles.join(' / ') }}</span>
    </p>
    <div v-if="loading" class="cp-skeleton-body" aria-label="正在加载内容" role="status">
      <div class="cp-skeleton-line" style="width: 72%" />
      <div class="cp-skeleton-line" style="width: 90%" />
      <div class="cp-skeleton-line" style="width: 58%" />
    </div>
    <slot v-else />
  </section>
</template>

<style scoped>
.cp-page-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}
.cp-page-title {
  margin: 6px 0 0;
  font-size: 20px;
}
.cp-route-tag {
  font-size: 12px;
  color: var(--cp-text-muted);
  background: var(--cp-surface-muted);
  padding: 4px 8px;
  border-radius: 4px;
}
.cp-page-summary {
  margin: 0 0 12px;
  color: var(--cp-text-muted);
}
.cp-page-roles {
  margin: 0;
  font-size: 13px;
}
.cp-skeleton-body {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-top: 16px;
}
</style>
