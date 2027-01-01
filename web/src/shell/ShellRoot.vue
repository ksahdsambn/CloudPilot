<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import AppLayout from './AppLayout.vue'
import ErrorBanner from './ErrorBanner.vue'
import ReauthPromptModal from './ReauthPromptModal.vue'
import { useAuthStore } from './authStore'

const route = useRoute()
const auth = useAuthStore()
const isPublicLayout = computed(() => route.meta.layout === 'public')
</script>

<template>
  <div v-if="isPublicLayout" class="cp-public-wrap">
    <a class="cp-skip-link" href="#cp-public-main">跳至主要内容</a>
    <div class="sr-only" :aria-live="auth.state.liveUrgency" aria-atomic="true">
      {{ auth.state.liveAnnouncement }}
    </div>
    <main id="cp-public-main" class="cp-public-shell" tabindex="-1">
      <div class="cp-public-inner">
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
  min-height: 100vh;
}
.cp-public-shell {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
}
.cp-public-inner {
  width: 100%;
  max-width: 520px;
}
</style>
