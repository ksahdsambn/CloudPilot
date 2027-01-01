<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ROLE_LABELS, filterNavSections } from './nav'
import { setSessionRevokedHandler, useAuthStore } from './authStore'
import DataFreshnessBadge from './DataFreshnessBadge.vue'
import ErrorBanner from './ErrorBanner.vue'
import ReauthPromptModal from './ReauthPromptModal.vue'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const searchQuery = ref('')
const sidebarCollapsed = ref(false)
const mobileDrawerOpen = ref(false)
const sidebarRef = ref<HTMLElement | null>(null)
const navRef = ref<HTMLElement | null>(null)
const drawerCloseBtn = ref<HTMLButtonElement | null>(null)
const menuTriggerBtn = ref<HTMLButtonElement | null>(null)

const visibleSections = computed(() => filterNavSections(auth.role.value))

const roleLabel = computed(() => {
  const role = auth.role.value
  return role ? ROLE_LABELS[role] : '未登录'
})

const sseBadgeInfo = computed(() => {
  switch (auth.state.sseStatus) {
    case 'connected':
      return {
        label: '实时连接：正常',
        icon: '●',
        cls: 'cp-badge cp-badge-success',
      }
    case 'connecting':
      return {
        label: '实时连接：连接中',
        icon: '◌',
        cls: 'cp-badge cp-badge-primary',
      }
    case 'reconnecting':
      return {
        label: '实时连接：重连中',
        icon: '↻',
        cls: 'cp-badge cp-badge-warning',
      }
    default:
      return {
        label: '实时连接：未连接',
        icon: '○',
        cls: 'cp-badge',
      }
  }
})

function isSectionActive(sectionTo: string, childPaths?: readonly { to: string }[]): boolean {
  if (route.path === sectionTo || route.path.startsWith(`${sectionTo}/`)) {
    return true
  }
  if (childPaths?.some((c) => route.path === c.to || route.path.startsWith(`${c.to}/`))) {
    return true
  }
  return false
}

function getDrawerFocusables(): HTMLElement[] {
  if (!sidebarRef.value) return []
  return Array.from(
    sidebarRef.value.querySelectorAll<HTMLElement>(
      'a[href]:not([tabindex="-1"]), button:not(:disabled):not([tabindex="-1"])',
    ),
  ).filter((el) => {
    const style = typeof window !== 'undefined' ? window.getComputedStyle(el) : null
    return !style || (style.display !== 'none' && style.visibility !== 'hidden')
  })
}

async function openMobileDrawer() {
  mobileDrawerOpen.value = true
  await nextTick()
  drawerCloseBtn.value?.focus()
}

function closeMobileDrawer(restoreFocus = true) {
  if (!mobileDrawerOpen.value) return
  mobileDrawerOpen.value = false
  if (restoreFocus) {
    nextTick(() => {
      menuTriggerBtn.value?.focus()
    })
  }
}

function handleGlobalKeydown(event: KeyboardEvent) {
  if (!mobileDrawerOpen.value) return
  if (event.key === 'Escape') {
    event.preventDefault()
    closeMobileDrawer(true)
    return
  }
  if (event.key === 'Tab') {
    const focusables = getDrawerFocusables()
    if (focusables.length === 0) return
    const first = focusables[0]
    const last = focusables[focusables.length - 1]
    if (!first || !last) return
    const active = document.activeElement as HTMLElement | null
    if (event.shiftKey) {
      if (active === first || !sidebarRef.value?.contains(active)) {
        event.preventDefault()
        last.focus()
      }
    } else if (active === last || !sidebarRef.value?.contains(active)) {
      event.preventDefault()
      first.focus()
    }
  }
}

function handleNavKeydown(event: KeyboardEvent) {
  if (!navRef.value) return
  if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
    return
  }
  const links = Array.from(navRef.value.querySelectorAll<HTMLElement>('a[href]'))
  if (links.length === 0) return
  const active = document.activeElement as HTMLElement | null
  const idx = active ? links.indexOf(active) : -1
  if (idx === -1) return

  event.preventDefault()
  let nextIdx = idx
  if (event.key === 'ArrowDown') {
    nextIdx = (idx + 1) % links.length
  } else if (event.key === 'ArrowUp') {
    nextIdx = (idx - 1 + links.length) % links.length
  } else if (event.key === 'Home') {
    nextIdx = 0
  } else if (event.key === 'End') {
    nextIdx = links.length - 1
  }
  links[nextIdx]?.focus()
}

function submitSearch() {
  const q = searchQuery.value.trim()
  router.push(q ? { path: '/search', query: { q } } : { path: '/search' })
}

async function handleLogout() {
  await auth.logout()
  router.push('/login')
}

async function handleResync() {
  await auth.refreshSession(true)
  auth.reconnectEventStream()
}

watch(
  () => route.fullPath,
  () => {
    closeMobileDrawer(false)
  },
)

watch(
  () => auth.isAuthenticated.value,
  (authed) => {
    if (authed) {
      auth.startEventStream()
    } else {
      auth.stopEventStream()
    }
  },
  { immediate: true },
)

onMounted(() => {
  window.addEventListener('keydown', handleGlobalKeydown)
  setSessionRevokedHandler(() => {
    if (route.path !== '/login') {
      router.push('/login?reason=revoked')
    }
  })
})

onBeforeUnmount(() => {
  window.removeEventListener('keydown', handleGlobalKeydown)
  setSessionRevokedHandler(null)
  auth.stopEventStream()
})
</script>

<template>
  <div class="cp-shell" :class="{ 'cp-shell-collapsed': sidebarCollapsed }">
    <a class="cp-skip-link" href="#cp-main-content">跳至主要内容</a>

    <div class="sr-only" :aria-live="auth.state.liveUrgency" aria-atomic="true">
      {{ auth.state.liveAnnouncement }}
    </div>

    <aside
      id="cp-primary-sidebar"
      ref="sidebarRef"
      class="cp-sidebar"
      :class="{ 'is-open': mobileDrawerOpen }"
      :role="mobileDrawerOpen ? 'dialog' : undefined"
      :aria-modal="mobileDrawerOpen ? 'true' : undefined"
      aria-label="主导航菜单"
      data-testid="primary-sidebar"
    >
      <div class="cp-sidebar-header">
        <RouterLink to="/overview" class="cp-brand">
          <span class="cp-brand-mark" aria-hidden="true">CP</span>
          <span v-if="!sidebarCollapsed" class="cp-brand-text">CloudPilot</span>
        </RouterLink>
        <button
          ref="drawerCloseBtn"
          type="button"
          class="cp-btn cp-btn-sm cp-mobile-only"
          aria-label="关闭导航抽屉"
          data-testid="mobile-drawer-close"
          @click="closeMobileDrawer(true)"
        >
          关闭
        </button>
        <button
          type="button"
          class="cp-btn cp-btn-sm cp-desktop-only"
          :aria-label="sidebarCollapsed ? '展开侧边栏' : '收起侧边栏'"
          :aria-expanded="!sidebarCollapsed"
          data-testid="sidebar-collapse-btn"
          @click="sidebarCollapsed = !sidebarCollapsed"
        >
          {{ sidebarCollapsed ? '展开' : '收起' }}
        </button>
      </div>

      <nav ref="navRef" class="cp-nav" aria-label="控制台功能分区" @keydown="handleNavKeydown">
        <div
          v-for="section in visibleSections"
          :key="section.id"
          class="cp-nav-group"
          :data-section-id="section.id"
        >
          <RouterLink
            :to="section.to"
            class="cp-nav-item"
            :class="{ 'is-active': isSectionActive(section.to, section.children) }"
            :aria-current="route.path === section.to ? 'page' : undefined"
            :aria-label="section.label"
            :title="sidebarCollapsed ? section.label : undefined"
          >
            <span class="cp-nav-short" aria-hidden="true">{{ section.shortLabel }}</span>
            <span v-if="!sidebarCollapsed" class="cp-nav-label">{{ section.label }}</span>
          </RouterLink>
          <div v-if="!sidebarCollapsed && section.children?.length" class="cp-nav-children">
            <RouterLink
              v-for="child in section.children"
              :key="child.to"
              :to="child.to"
              class="cp-nav-subitem"
              :class="{ 'is-active': route.path === child.to }"
              :aria-current="route.path === child.to ? 'page' : undefined"
            >
              {{ child.label }}
            </RouterLink>
          </div>
        </div>
      </nav>

      <p v-if="!sidebarCollapsed" class="cp-nav-authz-note">
        导航按角色过滤仅用于改善体验，最终权限由后端与数据库 RLS 强制执行。
      </p>
    </aside>

    <div
      v-if="mobileDrawerOpen"
      class="cp-drawer-backdrop"
      aria-hidden="true"
      data-testid="mobile-drawer-backdrop"
      @click="closeMobileDrawer(true)"
    />

    <div class="cp-main-wrap">
      <header class="cp-topbar">
        <div class="cp-topbar-left">
          <button
            ref="menuTriggerBtn"
            type="button"
            class="cp-btn cp-mobile-only"
            aria-label="打开导航菜单"
            aria-controls="cp-primary-sidebar"
            :aria-expanded="mobileDrawerOpen"
            data-testid="mobile-menu-trigger"
            @click="openMobileDrawer"
          >
            菜单
          </button>

          <form class="cp-search-form" role="search" @submit.prevent="submitSearch">
            <label for="cp-global-search" class="sr-only">全局跨对象搜索</label>
            <input
              id="cp-global-search"
              v-model="searchQuery"
              type="search"
              class="cp-search-input"
              placeholder="搜索实例、账号、DDNS、任务..."
            />
            <button type="submit" class="cp-btn">搜索</button>
          </form>
        </div>

        <div class="cp-topbar-meta">
          <div class="cp-status-cluster">
            <span
              :class="sseBadgeInfo.cls"
              role="status"
              aria-live="polite"
              data-testid="sse-status-badge"
            >
              <span aria-hidden="true">{{ sseBadgeInfo.icon }}</span>
              <span>{{ sseBadgeInfo.label }}</span>
            </span>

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

            <DataFreshnessBadge
              :updated-at="auth.state.dataUpdatedAt"
              :timezone="auth.state.user?.timezone"
            />
          </div>

          <div class="cp-user-menu">
            <span class="cp-badge cp-badge-primary" data-testid="user-role-badge">
              {{ roleLabel }}
            </span>
            <span
              v-if="auth.isReadonly.value"
              class="cp-badge cp-badge-warning"
              data-testid="readonly-mode-badge"
            >
              只读受限
            </span>
            <span
              v-if="auth.reauthenticated.value"
              class="cp-badge cp-badge-success"
              data-testid="reauth-active-badge"
            >
              已通过安全重认证
            </span>
            <span v-if="auth.state.user" class="cp-user-name">
              {{ auth.state.user.display_name || auth.state.user.username }}
            </span>
            <button
              v-if="auth.isAuthenticated.value"
              type="button"
              class="cp-btn cp-btn-sm"
              data-testid="logout-btn"
              @click="handleLogout"
            >
              退出
            </button>
          </div>
        </div>
      </header>

      <main id="cp-main-content" class="cp-main" tabindex="-1">
        <ErrorBanner
          :error="auth.state.globalError"
          :allow-retry="auth.hasRetryAction.value"
          :retrying="auth.state.retryingError"
          @retry="auth.retryGlobalError()"
          @dismiss="auth.setGlobalError(null)"
        />
        <slot />
      </main>
    </div>

    <ReauthPromptModal />
  </div>
</template>

<style scoped>
.cp-shell {
  display: flex;
  min-height: 100vh;
}
.cp-sidebar {
  width: var(--cp-sidebar-w);
  flex-shrink: 0;
  background: var(--cp-surface);
  border-right: 1px solid var(--cp-border);
  display: flex;
  flex-direction: column;
  padding: 12px;
  gap: 12px;
}
.cp-shell-collapsed .cp-sidebar {
  width: var(--cp-sidebar-collapsed-w);
  padding: 12px 8px;
}
.cp-sidebar-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.cp-brand {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  text-decoration: none;
  color: var(--cp-text);
  font-weight: 700;
}
.cp-brand-mark {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 32px;
  height: 32px;
  border-radius: 6px;
  background: var(--cp-primary);
  color: var(--cp-primary-contrast);
  font-size: 13px;
  flex-shrink: 0;
}
.cp-nav {
  display: flex;
  flex-direction: column;
  gap: 6px;
  overflow-y: auto;
  flex: 1;
}
.cp-nav-item,
.cp-nav-subitem {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 7px 10px;
  border-radius: 6px;
  color: var(--cp-text);
  text-decoration: none;
  font-size: 14px;
}
.cp-nav-item {
  font-weight: 600;
}
.cp-nav-short {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  border-radius: 4px;
  background: var(--cp-surface-muted);
  color: var(--cp-text-muted);
  font-size: 12px;
  font-weight: 700;
  flex-shrink: 0;
}
.cp-shell-collapsed .cp-nav-item {
  justify-content: center;
  padding: 8px;
}
.cp-nav-children {
  display: flex;
  flex-direction: column;
  padding-left: 14px;
  gap: 2px;
}
.cp-nav-subitem {
  font-size: 13px;
  color: var(--cp-text-muted);
}
.cp-nav-item:hover,
.cp-nav-subitem:hover {
  background: var(--cp-surface-muted);
}
.cp-nav-item.is-active,
.cp-nav-subitem.is-active {
  background: var(--cp-primary-bg);
  color: var(--cp-primary-hover);
}
.cp-nav-item.is-active .cp-nav-short {
  background: var(--cp-primary);
  color: var(--cp-primary-contrast);
}
.cp-nav-authz-note {
  margin: 0;
  padding-top: 8px;
  border-top: 1px solid var(--cp-border);
  font-size: 12px;
  color: var(--cp-text-muted);
}
.cp-main-wrap {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
}
.cp-topbar {
  min-height: var(--cp-topbar-h);
  background: var(--cp-surface);
  border-bottom: 1px solid var(--cp-border);
  padding: 8px 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.cp-topbar-left {
  display: flex;
  align-items: center;
  gap: 10px;
  flex: 1;
  min-width: 240px;
}
.cp-search-form {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 1;
  max-width: 420px;
  min-width: 0;
}
.cp-search-input {
  flex: 1;
  min-width: 0;
  min-height: 36px;
  padding: 6px 10px;
  border: 1px solid var(--cp-border-strong);
  border-radius: 6px;
  font-size: 14px;
  background: var(--cp-surface);
  color: var(--cp-text);
}
.cp-topbar-meta {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}
.cp-status-cluster,
.cp-user-menu {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.cp-user-name {
  font-weight: 600;
}
.cp-main {
  flex: 1;
  padding: 16px;
  max-width: 1400px;
  width: 100%;
}
.cp-mobile-only {
  display: none;
}
.cp-drawer-backdrop {
  display: none;
}
@media (max-width: 767px) {
  .cp-desktop-only {
    display: none;
  }
  .cp-mobile-only {
    display: inline-flex;
  }
  .cp-topbar {
    padding: 8px 12px;
  }
  .cp-topbar-left {
    width: 100%;
    min-width: 0;
  }
  .cp-topbar-meta {
    width: 100%;
    justify-content: space-between;
  }
  .cp-sidebar {
    position: fixed;
    top: 0;
    left: 0;
    bottom: 0;
    z-index: 50;
    transform: translateX(-100%);
    transition: transform 0.2s ease;
    width: min(280px, 85vw);
    box-shadow: var(--cp-shadow-lg);
  }
  .cp-sidebar.is-open {
    transform: translateX(0);
  }
  .cp-drawer-backdrop {
    display: block;
    position: fixed;
    inset: 0;
    background: var(--cp-backdrop);
    z-index: 40;
  }
  .cp-nav-item,
  .cp-nav-subitem {
    min-height: 44px;
  }
  .cp-search-input {
    min-height: 44px;
  }
  .cp-main {
    padding: 12px;
  }
}
</style>
