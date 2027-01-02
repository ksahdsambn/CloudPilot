<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, provide, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import BrandMark from '@/components/BrandMark.vue'
import CpIcon from '@/components/CpIcon.vue'
import UserAvatar from '@/components/UserAvatar.vue'
import { setSessionRevokedHandler, useAuthStore } from './authStore'
import DataFreshnessBadge from './DataFreshnessBadge.vue'
import ErrorBanner from './ErrorBanner.vue'
import { NAV_GROUP_LABELS, ROLE_LABELS, filterNavSections, type NavGroup, type NavSection } from './nav'
import { PAGE_HEADER_REGISTRY_KEY } from './pageHeaderContext'
import ReauthPromptModal from './ReauthPromptModal.vue'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const sidebarCollapsed = ref(false)
const tabletExpanded = ref(false)
const viewportWidth = ref(typeof window !== 'undefined' ? window.innerWidth : 1440)
const mobileDrawerOpen = ref(false)
const openFlyoutId = ref<string | null>(null)
const flyoutTop = ref(0)
const flyoutLeft = ref(272)
const expandedMobileSections = ref<Record<string, boolean>>({})
const profileMenuOpen = ref(false)
const pageHeaderCount = ref(0)

const sidebarRef = ref<HTMLElement | null>(null)
const navRef = ref<HTMLElement | null>(null)
const drawerCloseBtn = ref<HTMLButtonElement | null>(null)
const menuTriggerBtn = ref<HTMLButtonElement | null>(null)
const tabletMenuTriggerBtn = ref<HTMLButtonElement | null>(null)
const profileTriggerBtn = ref<HTMLButtonElement | null>(null)
const profileWrapRef = ref<HTMLElement | null>(null)
const flyoutRef = ref<HTMLElement | null>(null)
const lastFlyoutTrigger = ref<HTMLElement | null>(null)
let hoverFlyoutTimer: ReturnType<typeof setTimeout> | null = null

provide(PAGE_HEADER_REGISTRY_KEY, {
  register: () => {
    pageHeaderCount.value += 1
  },
  unregister: () => {
    pageHeaderCount.value = Math.max(0, pageHeaderCount.value - 1)
  },
})

const isCompactDesktop = computed(
  () => viewportWidth.value >= 1024 && viewportWidth.value <= 1279,
)

const isEffectivelyCollapsed = computed(() =>
  isCompactDesktop.value ? !tabletExpanded.value : sidebarCollapsed.value,
)

const hasMountedPageHeader = computed(() => pageHeaderCount.value > 0)

const visibleSections = computed(() => filterNavSections(auth.role.value))

const groupedSections = computed(() => {
  const order: NavGroup[] = ['standalone', 'cloud', 'ops', 'admin', 'bottom']
  return order
    .map((group) => ({
      group,
      label: NAV_GROUP_LABELS[group],
      items: visibleSections.value.filter((sec) => (sec.group ?? 'cloud') === group),
    }))
    .filter((bucket) => bucket.items.length > 0)
})

const activeFlyoutSection = computed<NavSection | null>(() => {
  if (!openFlyoutId.value) return null
  return visibleSections.value.find((s) => s.id === openFlyoutId.value) ?? null
})

const displayName = computed(
  () => auth.state.user?.display_name || auth.state.user?.username || '未登录',
)

const roleLabel = computed(() => {
  const role = auth.role.value
  return role ? ROLE_LABELS[role] : '未登录'
})

const activeSectionId = computed<string | null>(() => {
  const path = route.path
  let bestId: string | null = null
  let bestScore = -1

  for (const sec of visibleSections.value) {
    const candidates = [sec.to, ...(sec.children?.map((c) => c.to) ?? [])]
    for (const candidate of candidates) {
      if (path === candidate) {
        const score = 10000 + candidate.length
        if (score > bestScore) {
          bestScore = score
          bestId = sec.id
        }
      } else if (candidate !== '/' && path.startsWith(`${candidate}/`)) {
        const score = candidate.length
        if (score > bestScore) {
          bestScore = score
          bestId = sec.id
        }
      }
    }
  }
  return bestId
})

const sseBadgeInfo = computed(() => {
  switch (auth.state.sseStatus) {
    case 'connected':
      return {
        label: '实时更新',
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

function isChildActive(childTo: string): boolean {
  return route.path === childTo || (childTo !== '/' && route.path.startsWith(`${childTo}/`))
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
  closeFlyout(false)
  profileMenuOpen.value = false
  await nextTick()
  drawerCloseBtn.value?.focus()
}

function closeMobileDrawer(restoreFocus = true) {
  if (!mobileDrawerOpen.value) return
  mobileDrawerOpen.value = false
  if (restoreFocus) {
    nextTick(() => {
      const target =
        typeof window !== 'undefined' && window.innerWidth >= 768 && window.innerWidth < 1024
          ? tabletMenuTriggerBtn.value ?? menuTriggerBtn.value
          : menuTriggerBtn.value
      target?.focus()
    })
  }
}

function isDrawerViewport(): boolean {
  if (typeof window === 'undefined') return false
  return window.innerWidth < 1024
}

function cancelHoverFlyoutClose() {
  if (hoverFlyoutTimer) {
    clearTimeout(hoverFlyoutTimer)
    hoverFlyoutTimer = null
  }
}

function scheduleHoverFlyoutClose() {
  if (!isEffectivelyCollapsed.value || mobileDrawerOpen.value) return
  cancelHoverFlyoutClose()
  hoverFlyoutTimer = setTimeout(() => {
    closeFlyout(false)
    hoverFlyoutTimer = null
  }, 160)
}

function positionFlyoutFromTrigger(triggerEl?: HTMLElement | null) {
  if (triggerEl && typeof triggerEl.getBoundingClientRect === 'function') {
    const rowEl = triggerEl.closest('.cp-nav-row') ?? triggerEl
    const rect = rowEl.getBoundingClientRect()
    const sidebarRect = sidebarRef.value?.getBoundingClientRect()
    flyoutTop.value = Math.max(12, Math.min(rect.top, (window.innerHeight || 800) - 280))
    flyoutLeft.value = sidebarRect
      ? Math.round(sidebarRect.right + 8)
      : isEffectivelyCollapsed.value
        ? 80
        : 272
  }
}

function handleCollapsedRowEnter(section: NavSection, event: MouseEvent) {
  if (!isEffectivelyCollapsed.value || mobileDrawerOpen.value || isDrawerViewport()) return
  if (!section.children?.length) return
  cancelHoverFlyoutClose()
  openFlyoutId.value = section.id
  positionFlyoutFromTrigger(event.currentTarget as HTMLElement | null)
}

async function openFlyoutForSection(section: NavSection, triggerEl?: HTMLElement | null) {
  if (!section.children?.length) return
  cancelHoverFlyoutClose()
  if (mobileDrawerOpen.value || isDrawerViewport()) {
    expandedMobileSections.value = {
      ...expandedMobileSections.value,
      [section.id]: !expandedMobileSections.value[section.id],
    }
    return
  }

  if (openFlyoutId.value === section.id) {
    closeFlyout(true)
    return
  }

  lastFlyoutTrigger.value = triggerEl ?? (document.activeElement as HTMLElement | null)
  openFlyoutId.value = section.id
  positionFlyoutFromTrigger(triggerEl)

  await nextTick()
  const firstMenuItem = flyoutRef.value?.querySelector<HTMLElement>('a[href], button:not(:disabled)')
  firstMenuItem?.focus()
}

function closeFlyout(restoreFocus = true) {
  cancelHoverFlyoutClose()
  if (!openFlyoutId.value) return
  const trigger = lastFlyoutTrigger.value
  openFlyoutId.value = null
  lastFlyoutTrigger.value = null
  if (restoreFocus) {
    nextTick(() => {
      trigger?.focus?.()
    })
  }
}

async function toggleProfileMenu() {
  profileMenuOpen.value = !profileMenuOpen.value
  if (profileMenuOpen.value) {
    closeFlyout(false)
    await nextTick()
    const firstItem = profileWrapRef.value?.querySelector<HTMLElement>(
      '[role="menu"] a[href], [role="menu"] button:not(:disabled)',
    )
    firstItem?.focus()
  }
}

function closeProfileMenu(restoreFocus = true) {
  if (!profileMenuOpen.value) return
  profileMenuOpen.value = false
  if (restoreFocus) {
    nextTick(() => {
      profileTriggerBtn.value?.focus()
    })
  }
}

function toggleSidebarCollapse() {
  if (isCompactDesktop.value) {
    tabletExpanded.value = !tabletExpanded.value
  } else {
    sidebarCollapsed.value = !sidebarCollapsed.value
  }
  closeFlyout(false)
}

function handleResize() {
  if (typeof window !== 'undefined') {
    viewportWidth.value = window.innerWidth
  }
}

function handleDocumentClick(event: MouseEvent) {
  const target = event.target as Node | null
  if (!target) return

  if (openFlyoutId.value) {
    const insideFlyout = flyoutRef.value?.contains(target)
    const insideNav = navRef.value?.contains(target)
    if (!insideFlyout && !insideNav) {
      closeFlyout(false)
    }
  }

  if (profileMenuOpen.value && !profileWrapRef.value?.contains(target)) {
    closeProfileMenu(false)
  }
}

function handleGlobalKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape') {
    if (openFlyoutId.value) {
      event.preventDefault()
      closeFlyout(true)
      return
    }
    if (profileMenuOpen.value) {
      event.preventDefault()
      closeProfileMenu(true)
      return
    }
    if (mobileDrawerOpen.value) {
      event.preventDefault()
      closeMobileDrawer(true)
      return
    }
  }

  if (!mobileDrawerOpen.value) return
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

  if (event.key === 'ArrowRight') {
    const active = document.activeElement as HTMLElement | null
    const sectionEl = active?.closest<HTMLElement>('[data-section-id]')
    const sectionId = sectionEl?.dataset.sectionId
    if (sectionId) {
      const sec = visibleSections.value.find((s) => s.id === sectionId)
      if (sec?.children?.length) {
        event.preventDefault()
        void openFlyoutForSection(sec, active)
      }
    }
    return
  }

  if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
    return
  }

  const links = Array.from(navRef.value.querySelectorAll<HTMLElement>('a.cp-nav-item[href]'))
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

function handleFlyoutKeydown(event: KeyboardEvent) {
  if (event.key === 'ArrowLeft' || event.key === 'Escape') {
    event.preventDefault()
    closeFlyout(true)
    return
  }
  if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return
  const items = Array.from(flyoutRef.value?.querySelectorAll<HTMLElement>('a[href]') ?? [])
  if (items.length === 0) return
  const active = document.activeElement as HTMLElement | null
  const idx = active ? items.indexOf(active) : -1
  if (idx === -1) return
  event.preventDefault()
  let nextIdx = idx
  if (event.key === 'ArrowDown') nextIdx = (idx + 1) % items.length
  else if (event.key === 'ArrowUp') nextIdx = (idx - 1 + items.length) % items.length
  else if (event.key === 'Home') nextIdx = 0
  else if (event.key === 'End') nextIdx = items.length - 1
  items[nextIdx]?.focus()
}

async function handleLogout() {
  closeProfileMenu(false)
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
    closeFlyout(false)
    closeProfileMenu(false)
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
  if (typeof window !== 'undefined') {
    viewportWidth.value = window.innerWidth
    window.addEventListener('resize', handleResize)
    window.addEventListener('keydown', handleGlobalKeydown)
    document.addEventListener('click', handleDocumentClick)
  }
  setSessionRevokedHandler(() => {
    if (route.path !== '/login') {
      router.push('/login?reason=revoked')
    }
  })
})

onBeforeUnmount(() => {
  cancelHoverFlyoutClose()
  if (typeof window !== 'undefined') {
    window.removeEventListener('resize', handleResize)
    window.removeEventListener('keydown', handleGlobalKeydown)
    document.removeEventListener('click', handleDocumentClick)
  }
  setSessionRevokedHandler(null)
  auth.stopEventStream()
})
</script>

<template>
  <div
    class="cp-shell"
    :class="{
      'cp-shell-collapsed': isEffectivelyCollapsed,
      'cp-shell-tablet-expanded': tabletExpanded,
    }"
  >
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
        <RouterLink to="/overview" class="cp-brand" aria-label="CloudPilot 首页">
          <BrandMark :collapsed="isEffectivelyCollapsed && !mobileDrawerOpen" size="md" />
        </RouterLink>
        <button
          ref="drawerCloseBtn"
          type="button"
          class="cp-icon-close cp-drawer-only"
          aria-label="关闭导航抽屉"
          data-testid="mobile-drawer-close"
          @click="closeMobileDrawer(true)"
        >
          <CpIcon name="close" :size="20" />
        </button>
      </div>

      <nav ref="navRef" class="cp-nav" aria-label="控制台功能分区" @keydown="handleNavKeydown">
        <template v-for="bucket in groupedSections" :key="bucket.group">
          <div v-if="bucket.group === 'bottom'" class="cp-nav-divider" role="separator" />
          <div
            v-if="bucket.label && (!isEffectivelyCollapsed || mobileDrawerOpen)"
            class="cp-nav-group-title"
          >
            {{ bucket.label }}
          </div>

          <div
            v-for="section in bucket.items"
            :key="section.id"
            class="cp-nav-section"
            :data-section-id="section.id"
          >
            <div
              class="cp-nav-row"
              :class="{ 'is-active': activeSectionId === section.id }"
              @mouseenter="handleCollapsedRowEnter(section, $event)"
              @mouseleave="scheduleHoverFlyoutClose"
            >
              <RouterLink
                :to="section.to"
                class="cp-nav-item"
                :class="{ 'is-active': activeSectionId === section.id }"
                :aria-current="route.path === section.to ? 'page' : undefined"
                :aria-label="section.sidebarLabel || section.label"
                :title="isEffectivelyCollapsed && !mobileDrawerOpen ? section.sidebarLabel || section.label : undefined"
              >
                <CpIcon
                  :name="section.icon || 'overview'"
                  :size="20"
                  class="cp-nav-icon"
                />
                <span
                  class="cp-nav-label"
                  :class="{ 'sr-only': isEffectivelyCollapsed && !mobileDrawerOpen }"
                >
                  {{ section.sidebarLabel || section.label }}
                </span>
              </RouterLink>

              <button
                v-if="section.children?.length"
                type="button"
                class="cp-nav-expand-btn"
                aria-label="展开子菜单"
                :aria-expanded="
                  mobileDrawerOpen
                    ? Boolean(expandedMobileSections[section.id])
                    : openFlyoutId === section.id
                "
                :aria-haspopup="mobileDrawerOpen ? undefined : 'menu'"
                :data-testid="`nav-expand-${section.id}`"
                @click.stop="openFlyoutForSection(section, $event.currentTarget as HTMLElement)"
              >
                <CpIcon
                  :name="
                    mobileDrawerOpen && expandedMobileSections[section.id]
                      ? 'chevron-down'
                      : 'chevron-right'
                  "
                  :size="16"
                />
              </button>
            </div>

            <div
              v-if="mobileDrawerOpen && expandedMobileSections[section.id] && section.children?.length"
              class="cp-nav-inline-children"
            >
              <RouterLink
                v-for="child in section.children"
                :key="child.to"
                :to="child.to"
                class="cp-nav-subitem"
                :class="{ 'is-active': isChildActive(child.to) }"
                :aria-current="route.path === child.to ? 'page' : undefined"
              >
                {{ child.label }}
              </RouterLink>
            </div>
          </div>
        </template>
      </nav>

      <div ref="profileWrapRef" class="cp-profile-area">
        <div class="cp-profile-row">
          <div class="cp-profile-identity">
            <UserAvatar :name="displayName" :size="isEffectivelyCollapsed && !mobileDrawerOpen ? 40 : 48" />
            <div v-if="!isEffectivelyCollapsed || mobileDrawerOpen" class="cp-profile-text">
              <span class="cp-profile-name" data-testid="sidebar-user-name">{{ displayName }}</span>
              <div class="cp-profile-badges">
                <span class="cp-role-text" data-testid="user-role-badge">{{ roleLabel }}</span>
                <span
                  v-if="auth.isReadonly.value"
                  class="cp-readonly-pill"
                  data-testid="readonly-mode-badge"
                >
                  只读受限
                </span>
              </div>
            </div>
          </div>

          <button
            ref="profileTriggerBtn"
            type="button"
            class="cp-profile-menu-btn"
            aria-label="个人菜单"
            :aria-expanded="profileMenuOpen"
            aria-haspopup="menu"
            data-testid="profile-menu-trigger"
            @click.stop="toggleProfileMenu"
          >
            <CpIcon name="chevron-down" :size="18" />
          </button>
        </div>

        <div
          v-if="profileMenuOpen"
          class="cp-profile-dropdown"
          role="menu"
          aria-label="账户与界面操作"
          data-testid="profile-dropdown-menu"
        >
          <div class="cp-profile-dropdown-head">
            <strong class="cp-profile-dropdown-name">{{ displayName }}</strong>
            <span class="cp-profile-dropdown-meta">
              {{ auth.state.user?.email || auth.state.user?.username || roleLabel }}
            </span>
            <span
              v-if="auth.reauthenticated.value"
              class="cp-badge cp-badge-success cp-reauth-chip"
              data-testid="reauth-active-badge"
            >
              已通过安全重认证
            </span>
            <span
              v-else
              class="cp-badge cp-reauth-chip"
              data-testid="reauth-inactive-badge"
            >
              高危操作需 5 分钟重认证
            </span>
          </div>

          <div class="cp-profile-dropdown-divider" role="separator" />

          <RouterLink
            to="/search"
            role="menuitem"
            class="cp-profile-menu-item"
            data-testid="profile-search-link"
          >
            <CpIcon name="search" :size="16" />
            <span>全局搜索</span>
          </RouterLink>

          <button
            type="button"
            role="menuitem"
            class="cp-profile-menu-item cp-desktop-only-item"
            :aria-label="isEffectivelyCollapsed ? '展开侧边栏' : '收起侧边栏'"
            data-testid="sidebar-collapse-btn"
            @click="toggleSidebarCollapse"
          >
            <CpIcon :name="isEffectivelyCollapsed ? 'chevron-right' : 'chevron-left'" :size="16" />
            <span>{{ isEffectivelyCollapsed ? '展开侧边栏' : '收起侧边栏' }}</span>
          </button>

          <button
            v-if="auth.isAuthenticated.value"
            type="button"
            role="menuitem"
            class="cp-profile-menu-item cp-profile-menu-danger"
            data-testid="logout-btn"
            @click="handleLogout"
          >
            <CpIcon name="logout" :size="16" />
            <span>退出登录</span>
          </button>
        </div>
      </div>
    </aside>

    <!-- Desktop flyout submenu panel -->
    <div
      v-if="activeFlyoutSection && !mobileDrawerOpen"
      ref="flyoutRef"
      class="cp-nav-flyout"
      role="menu"
      :aria-label="`${activeFlyoutSection.sidebarLabel || activeFlyoutSection.label} 子菜单`"
      :style="{ top: `${flyoutTop}px`, left: `${flyoutLeft}px` }"
      :data-testid="`nav-flyout-${activeFlyoutSection.id}`"
      @mouseenter="cancelHoverFlyoutClose"
      @mouseleave="scheduleHoverFlyoutClose"
      @keydown="handleFlyoutKeydown"
    >
      <div class="cp-flyout-title">
        {{ activeFlyoutSection.sidebarLabel || activeFlyoutSection.label }}
      </div>
      <RouterLink
        v-for="child in activeFlyoutSection.children"
        :key="child.to"
        :to="child.to"
        role="menuitem"
        class="cp-flyout-item"
        :class="{ 'is-active': isChildActive(child.to) }"
        :aria-current="route.path === child.to ? 'page' : undefined"
        @click="closeFlyout(false)"
      >
        {{ child.label }}
      </RouterLink>
    </div>

    <div
      v-if="mobileDrawerOpen"
      class="cp-drawer-backdrop"
      aria-hidden="true"
      data-testid="mobile-drawer-backdrop"
      @click="closeMobileDrawer(true)"
    />

    <div class="cp-main-wrap">
      <!-- Single-line 56px mobile header (< 768px) -->
      <header class="cp-mobile-header">
        <div class="cp-mobile-header-left">
          <button
            ref="menuTriggerBtn"
            type="button"
            class="cp-mobile-icon-btn"
            aria-label="打开导航菜单"
            aria-controls="cp-primary-sidebar"
            :aria-expanded="mobileDrawerOpen"
            data-testid="mobile-menu-trigger"
            @click="openMobileDrawer"
          >
            <CpIcon name="menu" :size="20" />
          </button>
          <RouterLink to="/overview" class="cp-mobile-brand" aria-label="CloudPilot 首页">
            <BrandMark size="sm" />
          </RouterLink>
        </div>

        <div class="cp-mobile-header-actions">
          <RouterLink
            to="/search"
            class="cp-mobile-icon-btn"
            aria-label="全局搜索"
          >
            <CpIcon name="search" :size="20" />
          </RouterLink>
          <RouterLink
            to="/notifications/history"
            class="cp-mobile-icon-btn"
            aria-label="通知中心"
          >
            <CpIcon name="bell" :size="20" />
          </RouterLink>
        </div>
      </header>

      <!-- Tablet (768-1023px) floating drawer trigger on canvas -->
      <div class="cp-tablet-trigger-bar">
        <button
          ref="tabletMenuTriggerBtn"
          type="button"
          class="cp-tablet-menu-btn"
          aria-label="打开导航菜单"
          aria-controls="cp-primary-sidebar"
          :aria-expanded="mobileDrawerOpen"
          @click="openMobileDrawer"
        >
          <CpIcon name="menu" :size="20" />
          <span>导航菜单</span>
        </button>
      </div>

      <main id="cp-main-content" class="cp-main" tabindex="-1">
        <div v-if="!hasMountedPageHeader" class="cp-fallback-status-strip">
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
  min-height: 100dvh;
  background: var(--cp-bg, #EDF4F9);
}

.cp-sidebar {
  width: var(--cp-sidebar-w, 264px);
  height: 100dvh;
  position: sticky;
  top: 0;
  flex-shrink: 0;
  background: var(--cp-surface, #FFFFFF);
  border-right: 1px solid var(--cp-border, #E3EAF0);
  display: flex;
  flex-direction: column;
  z-index: 30;
}

.cp-shell-collapsed .cp-sidebar {
  width: var(--cp-sidebar-collapsed-w, 72px);
}

.cp-sidebar-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 20px 20px 14px;
  flex-shrink: 0;
}

.cp-shell-collapsed .cp-sidebar-header {
  justify-content: center;
  padding: 20px 12px 14px;
}

.cp-brand {
  display: inline-flex;
  align-items: center;
  text-decoration: none;
  border-radius: 10px;
}

.cp-icon-close {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 40px;
  height: 40px;
  border: 1px solid var(--cp-border, #E3EAF0);
  border-radius: 10px;
  background: var(--cp-surface, #FFFFFF);
  color: var(--cp-text-secondary, #303B50);
  cursor: pointer;
}

.cp-drawer-only {
  display: none;
}

.cp-nav {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  padding: 6px 0 12px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.cp-nav-group-title {
  padding: 20px 24px 6px;
  font-size: 13px;
  line-height: 18px;
  font-weight: 500;
  color: var(--cp-text-muted, #526176);
}

.cp-nav-divider {
  margin: 14px 18px 10px;
  height: 1px;
  background: var(--cp-border, #E3EAF0);
}

.cp-nav-section {
  display: flex;
  flex-direction: column;
}

.cp-nav-row {
  position: relative;
  display: flex;
  align-items: center;
  margin: 0 10px;
  border-radius: 12px;
  transition: background-color 0.12s cubic-bezier(0.2, 0, 0, 1);
}

.cp-nav-row:hover {
  background: #EFF6F4;
}

.cp-nav-row.is-active {
  background: var(--cp-primary-bg, #D5FBEF);
}

.cp-nav-item {
  flex: 1;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 14px;
  min-height: 48px;
  padding: 10px 14px 10px 20px;
  border-radius: 12px;
  color: var(--cp-text-secondary, #303B50);
  text-decoration: none;
  font-size: 16px;
  line-height: 24px;
  font-weight: 500;
  transition: color 0.12s cubic-bezier(0.2, 0, 0, 1);
}

.cp-shell-collapsed .cp-nav-item {
  justify-content: center;
  padding: 10px;
}

.cp-nav-row.is-active .cp-nav-item {
  color: var(--cp-primary-text, #004C3E);
  font-weight: 600;
}

.cp-nav-icon {
  flex-shrink: 0;
}

.cp-nav-label {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.cp-nav-expand-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 32px;
  height: 32px;
  margin-right: 6px;
  border: none;
  border-radius: 8px;
  background: transparent;
  color: var(--cp-text-muted, #526176);
  cursor: pointer;
  opacity: 0;
  transition: opacity 0.12s ease, background-color 0.12s ease, color 0.12s ease;
}

.cp-nav-row:hover .cp-nav-expand-btn,
.cp-nav-row:focus-within .cp-nav-expand-btn,
.cp-nav-expand-btn[aria-expanded='true'] {
  opacity: 1;
}

.cp-nav-expand-btn:hover {
  background: rgba(0, 76, 62, 0.1);
  color: var(--cp-primary-text, #004C3E);
}

.cp-shell-collapsed .cp-sidebar:not(.is-open) .cp-nav-expand-btn {
  position: absolute;
  right: 2px;
  top: 50%;
  transform: translateY(-50%);
  width: 20px;
  height: 28px;
  margin-right: 0;
}

.cp-nav-inline-children {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 2px 10px 6px 46px;
}

.cp-nav-subitem {
  display: flex;
  align-items: center;
  min-height: 40px;
  padding: 6px 12px;
  border-radius: 10px;
  color: var(--cp-text-muted, #526176);
  text-decoration: none;
  font-size: 14px;
  font-weight: 500;
}

.cp-nav-subitem:hover {
  background: #EFF6F4;
  color: var(--cp-text, #080B0D);
}

.cp-nav-subitem.is-active {
  background: var(--cp-primary-bg, #D5FBEF);
  color: var(--cp-primary-text, #004C3E);
  font-weight: 600;
}

.cp-nav-flyout {
  position: fixed;
  z-index: 60;
  min-width: 210px;
  padding: 8px;
  background: var(--cp-surface, #FFFFFF);
  border: 1px solid var(--cp-border, #E3EAF0);
  border-radius: 14px;
  box-shadow: var(--cp-shadow-menu, 0 8px 24px rgba(15, 36, 56, 0.12));
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.cp-flyout-title {
  padding: 6px 12px 8px;
  font-size: 12px;
  font-weight: 600;
  color: var(--cp-text-muted, #526176);
  border-bottom: 1px solid var(--cp-border, #E3EAF0);
  margin-bottom: 4px;
}

.cp-flyout-item {
  display: flex;
  align-items: center;
  min-height: 40px;
  padding: 8px 12px;
  border-radius: 10px;
  color: var(--cp-text-secondary, #303B50);
  text-decoration: none;
  font-size: 14px;
  font-weight: 500;
}

.cp-flyout-item:hover {
  background: #EFF6F4;
  color: var(--cp-primary, #005747);
}

.cp-flyout-item.is-active {
  background: var(--cp-primary-bg, #D5FBEF);
  color: var(--cp-primary-text, #004C3E);
  font-weight: 600;
}

.cp-profile-area {
  position: relative;
  flex-shrink: 0;
  padding: 14px 16px 18px;
  border-top: 1px solid var(--cp-border, #E3EAF0);
  background: var(--cp-surface, #FFFFFF);
}

.cp-shell-collapsed .cp-profile-area {
  padding: 12px 10px 16px;
}

.cp-profile-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.cp-shell-collapsed .cp-profile-row {
  flex-direction: column;
  gap: 6px;
}

.cp-profile-identity {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.cp-profile-text {
  display: flex;
  flex-direction: column;
  min-width: 0;
  gap: 2px;
}

.cp-profile-name {
  font-size: 15px;
  line-height: 20px;
  font-weight: 700;
  color: var(--cp-text, #080B0D);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.cp-profile-badges {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.cp-role-text {
  font-size: 13px;
  line-height: 18px;
  color: var(--cp-text-muted, #526176);
  font-weight: 500;
}

.cp-readonly-pill {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  background: #FFF5DE;
  color: #8B4B00;
}

.cp-profile-menu-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border: none;
  border-radius: 10px;
  background: transparent;
  color: var(--cp-text-muted, #526176);
  cursor: pointer;
  flex-shrink: 0;
}

.cp-profile-menu-btn:hover {
  background: var(--cp-surface-muted, #F4F6F9);
  color: var(--cp-text, #080B0D);
}

.cp-profile-dropdown {
  position: absolute;
  bottom: calc(100% + 8px);
  left: 12px;
  right: 12px;
  min-width: 216px;
  z-index: 65;
  padding: 8px;
  background: var(--cp-surface, #FFFFFF);
  border: 1px solid var(--cp-border, #E3EAF0);
  border-radius: 14px;
  box-shadow: var(--cp-shadow-menu, 0 8px 24px rgba(15, 36, 56, 0.12));
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.cp-shell-collapsed .cp-profile-dropdown {
  right: auto;
  left: 12px;
}

.cp-profile-dropdown-head {
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.cp-profile-dropdown-name {
  font-size: 14px;
  color: var(--cp-text, #080B0D);
}

.cp-profile-dropdown-meta {
  font-size: 12px;
  color: var(--cp-text-muted, #526176);
  word-break: break-all;
}

.cp-reauth-chip {
  align-self: flex-start;
  margin-top: 4px;
}

.cp-profile-dropdown-divider {
  height: 1px;
  background: var(--cp-border, #E3EAF0);
  margin: 4px 2px;
}

.cp-profile-menu-item {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  min-height: 40px;
  padding: 8px 10px;
  border: none;
  border-radius: 10px;
  background: transparent;
  color: var(--cp-text-secondary, #303B50);
  font-size: 14px;
  font-weight: 500;
  text-decoration: none;
  text-align: left;
  cursor: pointer;
}

.cp-profile-menu-item:hover {
  background: var(--cp-surface-muted, #F4F6F9);
  color: var(--cp-primary, #005747);
}

.cp-profile-menu-danger {
  color: #B4232E;
}

.cp-profile-menu-danger:hover {
  background: #FFF0F1;
  color: #B4232E;
}

.cp-main-wrap {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
}

.cp-main {
  flex: 1;
  width: 100%;
  max-width: 1600px;
  margin: 0 auto;
  padding: 32px 20px 32px 24px;
}

.cp-fallback-status-strip {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 14px;
}

.cp-mobile-header {
  display: none;
}

.cp-tablet-trigger-bar {
  display: none;
}

.cp-drawer-backdrop {
  display: none;
}

@media (max-width: 1439px) and (min-width: 1280px) {
  .cp-sidebar {
    width: 240px;
  }

  .cp-main {
    padding: 28px 20px;
  }
}

@media (max-width: 1279px) and (min-width: 1024px) {
  .cp-shell:not(.cp-shell-tablet-expanded) .cp-sidebar {
    width: var(--cp-sidebar-collapsed-w, 72px);
  }

  .cp-shell.cp-shell-tablet-expanded .cp-sidebar {
    width: 240px;
  }

  .cp-main {
    padding: 24px 20px;
  }
}

@media (max-width: 1023px) {
  .cp-drawer-only {
    display: inline-flex;
  }

  .cp-desktop-only-item {
    display: none;
  }

  .cp-sidebar {
    position: fixed;
    top: 0;
    left: 0;
    bottom: 0;
    z-index: 210;
    width: min(320px, 85vw);
    transform: translateX(-100%);
    transition: transform 0.22s cubic-bezier(0.2, 0, 0, 1);
    box-shadow: var(--cp-shadow-lg, 0 20px 56px rgba(15, 36, 56, 0.18));
  }

  .cp-sidebar.is-open {
    transform: translateX(0);
  }

  .cp-nav-expand-btn,
  .cp-profile-menu-btn {
    opacity: 1;
    min-width: 40px;
    min-height: 40px;
  }

  .cp-drawer-backdrop {
    display: block;
    position: fixed;
    inset: 0;
    background: var(--cp-backdrop, rgba(12, 31, 44, 0.36));
    z-index: 200;
  }
}

@media (min-width: 768px) and (max-width: 1023px) {
  .cp-tablet-trigger-bar {
    display: flex;
    align-items: center;
    padding: 16px 20px 0 24px;
  }

  .cp-tablet-menu-btn {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-height: 40px;
    padding: 6px 12px;
    border-radius: 12px;
    border: 1px solid var(--cp-border, #E3EAF0);
    background: var(--cp-surface, #FFFFFF);
    color: var(--cp-text-secondary, #303B50);
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
  }

  .cp-main {
    padding-top: 16px;
  }
}

@media (max-width: 767px) {
  .cp-mobile-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    height: 56px;
    padding: 0 16px;
    background: var(--cp-surface, #FFFFFF);
    border-bottom: 1px solid var(--cp-border, #E3EAF0);
    position: sticky;
    top: 0;
    z-index: 25;
  }

  .cp-mobile-header-left,
  .cp-mobile-header-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .cp-mobile-brand {
    display: inline-flex;
    align-items: center;
    text-decoration: none;
  }

  .cp-mobile-icon-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 44px;
    min-height: 44px;
    border-radius: 12px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--cp-text-secondary, #303B50);
    text-decoration: none;
    cursor: pointer;
  }

  .cp-mobile-icon-btn:hover {
    background: var(--cp-surface-muted, #F4F6F9);
  }

  .cp-nav-item,
  .cp-nav-subitem {
    min-height: 44px;
  }

  .cp-nav-expand-btn,
  .cp-profile-menu-btn {
    min-width: 44px;
    min-height: 44px;
  }

  .cp-main {
    padding: 16px;
  }
}
</style>
