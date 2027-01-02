<script setup lang="ts">
import { computed, inject, onBeforeUnmount, onMounted, ref } from 'vue'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from './authStore'
import DataFreshnessBadge from './DataFreshnessBadge.vue'
import { PAGE_HEADER_REGISTRY_KEY } from './pageHeaderContext'

const props = withDefaults(
  defineProps<{
    title: string
    count?: number | string | null
    countLabel?: string
    subtitle?: string
    showLiveStatus?: boolean
    showSearchLink?: boolean
    showBellLink?: boolean
    backTo?: string
    backLabel?: string
    breadcrumb?: string
    refreshAction?: () => void | Promise<void>
  }>(),
  {
    count: null,
    countLabel: undefined,
    subtitle: undefined,
    showLiveStatus: true,
    showSearchLink: false,
    showBellLink: false,
    backTo: undefined,
    backLabel: '返回',
    breadcrumb: undefined,
    refreshAction: undefined,
  },
)

const emit = defineEmits<{
  refresh: []
}>()

const auth = useAuthStore()
const registry = inject(PAGE_HEADER_REGISTRY_KEY, null)
const statusOpen = ref(false)
const refreshing = ref(false)
const statusWrapRef = ref<HTMLElement | null>(null)
const statusBtnRef = ref<HTMLButtonElement | null>(null)

const hasCount = computed(
  () => props.count !== null && props.count !== undefined && String(props.count) !== '',
)

const sseDisplay = computed(() => {
  switch (auth.state.sseStatus) {
    case 'connected':
      return {
        label: '实时更新',
        dotClass: 'cp-dot-live',
        detail: '实时事件流已连接',
      }
    case 'connecting':
      return {
        label: '连接中',
        dotClass: 'cp-dot-connecting',
        detail: '正在建立实时事件流连接',
      }
    case 'reconnecting':
      return {
        label: '重连中',
        dotClass: 'cp-dot-reconnecting',
        detail: '实时事件流中断，正在自动重连',
      }
    default:
      return {
        label: '未连接',
        dotClass: 'cp-dot-closed',
        detail: '实时事件流尚未连接',
      }
  }
})

function toggleStatusPopover() {
  statusOpen.value = !statusOpen.value
}

function closeStatusPopover(restoreFocus = false) {
  if (!statusOpen.value) return
  statusOpen.value = false
  if (restoreFocus) {
    statusBtnRef.value?.focus()
  }
}

function handleDocumentClick(event: MouseEvent) {
  if (!statusOpen.value || !statusWrapRef.value) return
  if (!statusWrapRef.value.contains(event.target as Node)) {
    closeStatusPopover(false)
  }
}

function handleKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape' && statusOpen.value) {
    event.preventDefault()
    closeStatusPopover(true)
  }
}

async function handleResync() {
  await auth.refreshSession(true)
  auth.reconnectEventStream()
}

async function handleManualRefresh() {
  if (refreshing.value) return
  refreshing.value = true
  try {
    emit('refresh')
    if (props.refreshAction) {
      await props.refreshAction()
    } else if (auth.isAuthenticated.value) {
      await auth.refreshSession(true)
    }
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('cp:refresh-requested'))
    }
  } finally {
    refreshing.value = false
  }
}

onMounted(() => {
  registry?.register()
  if (typeof document !== 'undefined') {
    document.addEventListener('click', handleDocumentClick)
    document.addEventListener('keydown', handleKeydown)
  }
})

onBeforeUnmount(() => {
  registry?.unregister()
  if (typeof document !== 'undefined') {
    document.removeEventListener('click', handleDocumentClick)
    document.removeEventListener('keydown', handleKeydown)
  }
})
</script>

<template>
  <header class="cp-page-header-shell" data-testid="page-header">
    <div v-if="backTo || breadcrumb" class="cp-back-row">
      <RouterLink v-if="backTo" :to="backTo" class="cp-back-link">
        <CpIcon name="chevron-left" :size="16" />
        <span>{{ backLabel }}</span>
      </RouterLink>
      <span v-if="backTo && breadcrumb" class="cp-breadcrumb-sep" aria-hidden="true">/</span>
      <span v-if="breadcrumb" class="cp-breadcrumb-current">{{ breadcrumb }}</span>
    </div>

    <div class="cp-ph-main-row">
      <div class="cp-ph-title-group">
        <div class="cp-ph-title-line">
          <h1 class="cp-ph-title">{{ title }}</h1>
          <span
            v-if="hasCount"
            class="cp-ph-count"
            :aria-label="countLabel || `共 ${count}`"
            data-testid="page-header-count"
          >
            {{ count }}
          </span>
          <slot name="badge" />
          <div v-if="showLiveStatus" ref="statusWrapRef" class="cp-ph-status-wrap">
            <button
              ref="statusBtnRef"
              type="button"
              class="cp-ph-status-btn"
              :aria-expanded="statusOpen"
              aria-haspopup="dialog"
              :aria-label="`实时状态：${sseDisplay.label}`"
              data-testid="sse-status-badge"
              @click="toggleStatusPopover"
            >
              <span class="cp-ph-status-dot" :class="sseDisplay.dotClass" aria-hidden="true" />
              <span>{{ sseDisplay.label }}</span>
            </button>

            <div
              v-if="statusOpen"
              class="cp-ph-status-popover"
              role="dialog"
              aria-label="实时连接与数据采样状态"
            >
              <p class="cp-ph-popover-line">{{ sseDisplay.detail }}</p>
              <div class="cp-ph-popover-freshness">
                <DataFreshnessBadge
                  :updated-at="auth.state.dataUpdatedAt"
                  :timezone="auth.state.user?.timezone"
                />
              </div>
              <div class="cp-ph-popover-actions">
                <button
                  type="button"
                  class="cp-btn cp-btn-sm"
                  data-testid="sse-refresh-btn"
                  :disabled="refreshing"
                  @click="handleManualRefresh"
                >
                  {{ refreshing ? '刷新中…' : '立即刷新' }}
                </button>
                <button
                  v-if="auth.isAuthenticated.value && auth.state.sseStatus === 'closed'"
                  type="button"
                  class="cp-btn cp-btn-sm"
                  data-testid="sse-reconnect-btn"
                  @click="auth.reconnectEventStream()"
                >
                  重连实时流
                </button>
                <button
                  v-if="auth.state.resyncNeeded"
                  type="button"
                  class="cp-btn cp-btn-sm cp-btn-warning"
                  data-testid="sse-resync-btn"
                  @click="handleResync"
                >
                  需要全量同步
                </button>
                <slot name="popover-actions" />
              </div>
            </div>
          </div>

          <slot name="status-extra" />
        </div>
        <p v-if="subtitle" class="cp-ph-subtitle">{{ subtitle }}</p>
      </div>

      <div class="cp-ph-tools">
        <RouterLink
          v-if="showSearchLink"
          to="/search"
          class="cp-ph-icon-btn"
          aria-label="全局搜索"
          title="全局搜索"
          data-testid="header-search-link"
        >
          <CpIcon name="search" :size="20" />
        </RouterLink>
        <RouterLink
          v-if="showBellLink"
          to="/notifications/history"
          class="cp-ph-icon-btn"
          aria-label="通知中心"
          title="通知中心"
          data-testid="header-bell-link"
        >
          <CpIcon name="bell" :size="20" />
        </RouterLink>
        <slot name="actions" />
      </div>
    </div>

    <div v-if="$slots.below" class="cp-ph-below">
      <slot name="below" />
    </div>
  </header>
</template>

<style scoped>
.cp-page-header-shell {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-bottom: 20px;
  background: transparent;
}

.cp-back-row {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 14px;
  color: var(--cp-text-muted, #526176);
}

.cp-back-link {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  color: var(--cp-text-muted, #526176);
  text-decoration: none;
  font-weight: 500;
  border-radius: 8px;
  padding: 2px 4px;
  margin-left: -4px;
}

.cp-back-link:hover {
  color: var(--cp-primary, #005747);
  background: rgba(0, 87, 71, 0.06);
}

.cp-breadcrumb-sep {
  color: var(--cp-border-strong, #7A899B);
}

.cp-breadcrumb-current {
  color: var(--cp-text-secondary, #303B50);
  font-weight: 500;
}

.cp-ph-main-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 16px;
}

.cp-ph-title-group {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.cp-ph-title-line {
  position: relative;
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
}

.cp-ph-title {
  margin: 0;
  font-size: 36px;
  line-height: 44px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--cp-text, #080B0D);
}

.cp-ph-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 28px;
  padding: 2px 10px;
  border-radius: 10px;
  background: #E2EAEF;
  color: var(--cp-text-secondary, #303B50);
  font-size: 15px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}

.cp-ph-status-wrap {
  position: relative;
  display: inline-flex;
  align-items: center;
}

.cp-ph-status-btn {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  min-height: 30px;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--cp-text-muted, #526176);
  font-size: 14px;
  font-weight: 500;
  cursor: pointer;
  transition: background-color 0.12s ease, border-color 0.12s ease, color 0.12s ease;
}

.cp-ph-status-btn:hover {
  background: rgba(255, 255, 255, 0.72);
  border-color: var(--cp-border, #E3EAF0);
  color: var(--cp-text, #080B0D);
}

.cp-ph-status-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}

.cp-dot-live {
  background: #00AE42;
}

.cp-dot-connecting {
  background: #007967;
}

.cp-dot-reconnecting {
  background: #FF9900;
}

.cp-dot-closed {
  background: #7C8595;
}

.cp-ph-status-popover {
  position: absolute;
  top: calc(100% + 8px);
  left: 0;
  z-index: 35;
  min-width: 260px;
  max-width: min(320px, calc(100vw - 32px));
  padding: 14px;
  background: var(--cp-surface, #FFFFFF);
  border: 1px solid var(--cp-border, #E3EAF0);
  border-radius: 14px;
  box-shadow: var(--cp-shadow-menu, 0 8px 24px rgba(15, 36, 56, 0.12));
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.cp-ph-popover-line {
  margin: 0;
  font-size: 13px;
  font-weight: 600;
  color: var(--cp-text, #080B0D);
}

.cp-ph-popover-freshness {
  display: flex;
  flex-wrap: wrap;
}

.cp-ph-popover-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.cp-ph-popover-actions:empty {
  display: none;
}

.cp-ph-subtitle {
  margin: 0;
  font-size: 14px;
  line-height: 20px;
  color: var(--cp-text-muted, #526176);
}

.cp-ph-tools {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}

.cp-ph-icon-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 40px;
  height: 40px;
  border-radius: 12px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--cp-text-secondary, #303B50);
  text-decoration: none;
  transition: background-color 0.12s ease, border-color 0.12s ease, color 0.12s ease;
}

.cp-ph-icon-btn:hover {
  background: var(--cp-surface, #FFFFFF);
  border-color: var(--cp-border, #E3EAF0);
  color: var(--cp-primary, #005747);
}

.cp-ph-below {
  margin-top: 2px;
}

@media (max-width: 1023px) {
  .cp-back-link {
    min-height: 40px;
  }

  .cp-ph-status-btn {
    min-height: 40px;
  }
}

@media (max-width: 767px) {
  .cp-ph-title {
    font-size: 24px;
    line-height: 32px;
  }

  .cp-ph-status-wrap {
    position: static;
  }

  .cp-ph-status-popover {
    left: 0;
    right: 0;
    top: calc(100% + 6px);
    min-width: 0;
    width: 100%;
    max-width: calc(100vw - 32px);
  }

  .cp-back-link {
    min-height: 44px;
  }

  .cp-ph-status-btn {
    min-height: 44px;
  }

  .cp-ph-tools {
    gap: 8px;
  }

  .cp-ph-icon-btn {
    min-width: 44px;
    min-height: 44px;
  }
}
</style>
