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
  <section class="cp-shell-skeleton-card" :aria-label="title" :aria-busy="loading">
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
.cp-shell-skeleton-card {
  background: var(--cp-surface, #FFFFFF);
  border: 1px solid var(--cp-border, #E3EAF0);
  border-radius: var(--cp-radius, 18px);
  box-shadow: var(--cp-shadow-card, 0 3px 8px rgba(22, 48, 69, 0.07), 0 1px 2px rgba(22, 48, 69, 0.04));
  padding: 24px;
}

.cp-page-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}

.cp-page-title {
  margin: 8px 0 0;
  font-size: 22px;
  font-weight: 700;
  color: var(--cp-text, #080B0D);
}

.cp-route-tag {
  font-size: 12px;
  color: var(--cp-text-muted, #526176);
  background: var(--cp-surface-muted, #F4F6F9);
  padding: 4px 10px;
  border-radius: 8px;
}

.cp-page-summary {
  margin: 0 0 12px;
  color: var(--cp-text-muted, #526176);
}

.cp-page-roles {
  margin: 0;
  font-size: 13px;
  color: var(--cp-text-secondary, #303B50);
}

.cp-skeleton-body {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-top: 16px;
}
</style>
