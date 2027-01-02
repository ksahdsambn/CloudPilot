<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import BrandMark from '@/components/BrandMark.vue'
import AppLayout from './AppLayout.vue'
import ErrorBanner from './ErrorBanner.vue'
import ReauthPromptModal from './ReauthPromptModal.vue'
import { useAuthStore } from './authStore'

const route = useRoute()
const auth = useAuthStore()
const isPublicLayout = computed(
  () =>
    route.meta.layout === 'public' ||
    (Boolean(route.meta.public) && !auth.isAuthenticated.value),
)
</script>

<template>
  <div v-if="isPublicLayout" class="cp-public-wrap">
    <a class="cp-skip-link" href="#cp-public-main">跳至主要内容</a>
    <div class="sr-only" :aria-live="auth.state.liveUrgency" aria-atomic="true">
      {{ auth.state.liveAnnouncement }}
    </div>
    <main id="cp-public-main" class="cp-public-shell" tabindex="-1">
      <div class="cp-public-card">
        <div class="cp-public-brand">
          <BrandMark size="lg" />
        </div>
        <ErrorBanner
          :error="auth.state.globalError"
          :allow-retry="auth.hasRetryAction.value"
          :retrying="auth.state.retryingError"
          @retry="auth.retryGlobalError()"
          @dismiss="auth.setGlobalError(null)"
        />
        <RouterView />
      </div>
    </main>
    <ReauthPromptModal />
  </div>
  <AppLayout v-else>
    <RouterView />
  </AppLayout>
</template>

<style scoped>
.cp-public-wrap {
  min-height: 100dvh;
  background: var(--cp-bg, #EDF4F9);
}

.cp-public-shell {
  min-height: 100dvh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px 16px;
}

.cp-public-card {
  width: 100%;
  max-width: 440px;
  background: var(--cp-surface, #FFFFFF);
  border: 1px solid var(--cp-border, #E3EAF0);
  border-radius: var(--cp-radius, 18px);
  box-shadow: var(--cp-shadow-card, 0 3px 8px rgba(22, 48, 69, 0.07), 0 1px 2px rgba(22, 48, 69, 0.04));
  padding: 28px 24px;
}

.cp-public-brand {
  display: flex;
  justify-content: center;
  margin-bottom: 20px;
}

.cp-public-card :deep(.cp-auth-card) {
  max-width: none;
  padding: 0;
  border: 0;
  border-radius: 0;
  box-shadow: none;
  background: transparent;
}

.cp-public-card :deep(.cp-auth-brand) {
  display: none;
}

.cp-public-card :deep(.cp-status-page) {
  min-height: auto;
  padding: 0;
}

.cp-public-card :deep(.cp-status-card) {
  border: 0;
  box-shadow: none;
  padding: 8px 0;
}

@media (max-width: 767px) {
  .cp-public-shell {
    padding: 16px 12px;
  }

  .cp-public-card {
    padding: 22px 18px;
  }
}
</style>
