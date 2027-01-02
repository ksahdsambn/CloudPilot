<script setup lang="ts">
import CpIcon, { type CpIconName } from '@/components/CpIcon.vue'

withDefaults(
  defineProps<{
    title: string
    description?: string
    icon?: CpIconName
  }>(),
  {
    description: undefined,
    icon: 'info',
  },
)
</script>

<template>
  <div class="cp-empty-state" data-testid="empty-state">
    <div class="cp-empty-icon-wrap" aria-hidden="true">
      <CpIcon :name="icon" :size="24" />
    </div>
    <h2 class="cp-empty-title">{{ title }}</h2>
    <p v-if="description" class="cp-empty-desc">{{ description }}</p>
    <div v-if="$slots.actions" class="cp-empty-actions">
      <slot name="actions" />
    </div>
  </div>
</template>

<style scoped>
.cp-empty-state {
  background: var(--cp-surface, #FFFFFF);
  border: 1px solid var(--cp-border, #E3EAF0);
  border-radius: var(--cp-radius, 18px);
  box-shadow: var(--cp-shadow-card, 0 3px 8px rgba(22, 48, 69, 0.07), 0 1px 2px rgba(22, 48, 69, 0.04));
  padding: 40px 24px;
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
}

.cp-empty-icon-wrap {
  width: 52px;
  height: 52px;
  border-radius: 14px;
  background: var(--cp-surface-muted, #F4F6F9);
  color: var(--cp-primary, #005747);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  margin-bottom: 4px;
}

.cp-empty-title {
  margin: 0;
  font-size: 18px;
  font-weight: 700;
  color: var(--cp-text, #080B0D);
}

.cp-empty-desc {
  margin: 0;
  max-width: 480px;
  font-size: 14px;
  line-height: 1.55;
  color: var(--cp-text-muted, #526176);
}

.cp-empty-actions {
  margin-top: 8px;
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 10px;
}
</style>
