import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import { nextTick } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'
import AppLayout from '../AppLayout.vue'
import {
  markDataFresh,
  resetAuthStoreForTest,
  setAuthenticatedUser,
  setGlobalError,
} from '../authStore'
import { NAV_SECTIONS } from '../nav'
import { ApiError } from '@/api/client'
import { routes } from '@/router'

function makeUser(role: 'super_admin' | 'member' | 'readonly', extra?: { reauthenticated_until?: string | null }) {
  return {
    id: `u_${role}`,
    username: role,
    email: `${role}@example.com`,
    display_name: role === 'super_admin' ? '超管' : role === 'member' ? '成员' : '只读',
    role,
    disabled: false,
    totp_enabled: role === 'super_admin',
    passkey_count: 0,
    timezone: 'Asia/Shanghai',
    reauthenticated_until: extra?.reauthenticated_until ?? null,
    created_at: '2026-12-31T00:00:00Z',
  }
}

async function mountShell(
  role: 'super_admin' | 'member' | 'readonly' = 'member',
  path = '/overview',
  extra?: { reauthenticated_until?: string | null },
) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  await router.push(path)
  await router.isReady()

  setAuthenticatedUser(makeUser(role, extra))
  markDataFresh('2026-12-31T10:30:00Z')

  const wrapper = mount(AppLayout, {
    attachTo: document.body,
    global: {
      plugins: [router],
    },
    slots: {
      default: '<div>主体内容</div>',
    },
  })

  return { wrapper, router }
}

describe('AppLayout', () => {
  const originalInnerWidth = window.innerWidth

  beforeEach(() => {
    resetAuthStoreForTest()
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: 1440,
    })
  })

  afterEach(() => {
    resetAuthStoreForTest()
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: originalInnerWidth,
    })
    vi.restoreAllMocks()
    document.body.innerHTML = ''
  })

  it('shows all 11 navigation partitions and flyout children for super_admin', async () => {
    const { wrapper } = await mountShell('super_admin')
    expect(NAV_SECTIONS).toHaveLength(11)
    expect(wrapper.get('[data-testid="user-role-badge"]').text()).toBe('超级管理员')

    for (const sec of NAV_SECTIONS) {
      expect(wrapper.text()).toContain(sec.sidebarLabel || sec.label)
    }

    await wrapper.get('[data-testid="nav-expand-accounts"]').trigger('click')
    expect(wrapper.get('[data-testid="nav-flyout-accounts"]').text()).toContain('未分配资源认领')

    await wrapper.get('[data-testid="nav-expand-traffic"]').trigger('click')
    expect(wrapper.get('[data-testid="nav-flyout-traffic"]').text()).toContain('共享流量池')

    await wrapper.get('[data-testid="nav-expand-automation"]').trigger('click')
    expect(wrapper.get('[data-testid="nav-flyout-automation"]').text()).toContain('自动快照策略')

    await wrapper.get('[data-testid="nav-expand-logs"]').trigger('click')
    const logsText = wrapper.get('[data-testid="nav-flyout-logs"]').text()
    expect(logsText).toContain('云 API 调用日志')
    expect(logsText).toContain('系统组件日志')

    await wrapper.get('[data-testid="nav-expand-settings"]').trigger('click')
    expect(wrapper.get('[data-testid="nav-flyout-settings"]').text()).toContain('加密备份与恢复')

    wrapper.unmount()
  })

  it('filters admin-only partitions and items for member', async () => {
    const { wrapper } = await mountShell('member')
    expect(wrapper.get('[data-testid="user-role-badge"]').text()).toBe('普通用户')
    expect(wrapper.text()).toContain('总览')
    expect(wrapper.text()).toContain('系统设置')
    expect(wrapper.text()).not.toContain('用户管理')

    await wrapper.get('[data-testid="nav-expand-compute"]').trigger('click')
    expect(wrapper.get('[data-testid="nav-flyout-compute"]').text()).toContain('创建服务器')

    await wrapper.get('[data-testid="nav-expand-dns"]').trigger('click')
    expect(wrapper.get('[data-testid="nav-flyout-dns"]').text()).toContain('DNS 服务商')

    await wrapper.get('[data-testid="nav-expand-accounts"]').trigger('click')
    expect(wrapper.get('[data-testid="nav-flyout-accounts"]').text()).not.toContain('未分配资源认领')

    await wrapper.get('[data-testid="nav-expand-traffic"]').trigger('click')
    expect(wrapper.get('[data-testid="nav-flyout-traffic"]').text()).not.toContain('共享流量池')

    await wrapper.get('[data-testid="nav-expand-logs"]').trigger('click')
    const logsText = wrapper.get('[data-testid="nav-flyout-logs"]').text()
    expect(logsText).not.toContain('云 API 调用日志')
    expect(logsText).not.toContain('系统组件日志')

    await wrapper.get('[data-testid="nav-expand-settings"]').trigger('click')
    expect(wrapper.get('[data-testid="nav-flyout-settings"]').text()).not.toContain('加密备份与恢复')

    wrapper.unmount()
  })

  it('hides write-only routes and renders readonly indicator for readonly', async () => {
    const { wrapper } = await mountShell('readonly')
    expect(wrapper.get('[data-testid="user-role-badge"]').text()).toBe('只读用户')
    expect(wrapper.get('[data-testid="readonly-mode-badge"]').text()).toContain('只读受限')
    expect(wrapper.text()).not.toContain('用户管理')

    await wrapper.get('[data-testid="nav-expand-compute"]').trigger('click')
    const computeFlyout = wrapper.get('[data-testid="nav-flyout-compute"]').text()
    expect(computeFlyout).toContain('服务器列表')
    expect(computeFlyout).not.toContain('创建服务器')

    await wrapper.get('[data-testid="nav-expand-dns"]').trigger('click')
    expect(wrapper.get('[data-testid="nav-flyout-dns"]').text()).not.toContain('DNS 服务商')

    wrapper.unmount()
  })

  it('toggles mobile drawer, expands inline submenus, handles Escape, and restores focus', async () => {
    const { wrapper } = await mountShell('member')
    const trigger = wrapper.get('[data-testid="mobile-menu-trigger"]')
    const sidebar = wrapper.get('[data-testid="primary-sidebar"]')

    expect(sidebar.classes()).not.toContain('is-open')
    expect(trigger.attributes('aria-expanded')).toBe('false')

    await trigger.trigger('click')
    await nextTick()

    expect(sidebar.classes()).toContain('is-open')
    expect(trigger.attributes('aria-expanded')).toBe('true')
    expect(sidebar.attributes('aria-modal')).toBe('true')
    expect(wrapper.find('[data-testid="mobile-drawer-backdrop"]').exists()).toBe(true)

    const closeBtn = wrapper.get('[data-testid="mobile-drawer-close"]').element as HTMLElement
    expect(document.activeElement).toBe(closeBtn)

    await wrapper.get('[data-testid="nav-expand-automation"]').trigger('click')
    expect(sidebar.text()).toContain('自动快照策略')

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    await nextTick()

    expect(sidebar.classes()).not.toContain('is-open')
    expect(trigger.attributes('aria-expanded')).toBe('false')
    expect(document.activeElement).toBe(trigger.element)
    wrapper.unmount()
  })

  it('supports ArrowDown/ArrowUp/Home/End/ArrowRight keyboard navigation and Escape on flyout', async () => {
    const { wrapper } = await mountShell('member')
    const navLinks = wrapper.findAll('.cp-nav a.cp-nav-item[href]')
    expect(navLinks.length).toBe(10)

    const firstLink = navLinks[0]!.element as HTMLElement
    const secondLink = navLinks[1]!.element as HTMLElement
    const lastLink = navLinks[navLinks.length - 1]!.element as HTMLElement

    firstLink.focus()
    expect(document.activeElement).toBe(firstLink)

    await wrapper.get('.cp-nav').trigger('keydown', { key: 'ArrowDown' })
    expect(document.activeElement).toBe(secondLink)

    await wrapper.get('.cp-nav').trigger('keydown', { key: 'ArrowRight' })
    await nextTick()
    expect(wrapper.find('[data-testid="nav-flyout-accounts"]').exists()).toBe(true)

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    await nextTick()
    expect(wrapper.find('[data-testid="nav-flyout-accounts"]').exists()).toBe(false)
    expect(document.activeElement).toBe(secondLink)

    await wrapper.get('.cp-nav').trigger('keydown', { key: 'End' })
    expect(document.activeElement).toBe(lastLink)

    await wrapper.get('.cp-nav').trigger('keydown', { key: 'Home' })
    expect(document.activeElement).toBe(firstLink)

    wrapper.unmount()
  })

  it('opens bottom profile dropdown menu with search, collapse toggle, reauth badge, and logout', async () => {
    const futureIso = new Date(Date.now() + 240_000).toISOString()
    const { wrapper } = await mountShell('super_admin', '/overview', {
      reauthenticated_until: futureIso,
    })

    const profileBtn = wrapper.get('[data-testid="profile-menu-trigger"]')
    await profileBtn.trigger('click')
    await nextTick()

    const menu = wrapper.get('[data-testid="profile-dropdown-menu"]')
    expect(menu.get('[data-testid="reauth-active-badge"]').text()).toContain('已通过安全重认证')
    expect(menu.get('[data-testid="profile-search-link"]').attributes('href')).toBe('/search')
    expect(menu.find('[data-testid="logout-btn"]').exists()).toBe(true)

    await menu.get('[data-testid="sidebar-collapse-btn"]').trigger('click')
    await nextTick()
    expect(wrapper.classes()).toContain('cp-shell-collapsed')

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    await nextTick()
    expect(wrapper.find('[data-testid="profile-dropdown-menu"]').exists()).toBe(false)
    expect(document.activeElement).toBe(profileBtn.element)

    wrapper.unmount()
  })

  it('defaults sidebar to collapsed at 1024-1279px and expands via sidebar-collapse-btn', async () => {
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: 1100,
    })
    const { wrapper } = await mountShell('member')
    await nextTick()

    expect(wrapper.classes()).toContain('cp-shell-collapsed')
    expect(wrapper.classes()).not.toContain('cp-shell-tablet-expanded')

    await wrapper.get('[data-testid="profile-menu-trigger"]').trigger('click')
    await nextTick()

    const collapseBtn = wrapper.get('[data-testid="sidebar-collapse-btn"]')
    expect(collapseBtn.attributes('aria-label')).toBe('展开侧边栏')

    await collapseBtn.trigger('click')
    await nextTick()

    expect(wrapper.classes()).not.toContain('cp-shell-collapsed')
    expect(wrapper.classes()).toContain('cp-shell-tablet-expanded')
    expect(wrapper.get('[data-testid="sidebar-collapse-btn"]').attributes('aria-label')).toBe('收起侧边栏')

    wrapper.unmount()
  })

  it('highlights exactly one active nav leaf across detail, settings, and search routes', async () => {
    const { wrapper, router } = await mountShell('super_admin', '/instances/inst_123')
    await nextTick()
    let activeRows = wrapper.findAll('.cp-nav-row.is-active')
    expect(activeRows).toHaveLength(1)
    expect(activeRows[0]!.text()).toContain('服务器')

    await router.push('/settings/backups')
    await nextTick()
    activeRows = wrapper.findAll('.cp-nav-row.is-active')
    expect(activeRows).toHaveLength(1)
    expect(activeRows[0]!.text()).toContain('系统设置')

    await router.push('/search')
    await nextTick()
    activeRows = wrapper.findAll('.cp-nav-row.is-active')
    expect(activeRows).toHaveLength(1)
    expect(activeRows[0]!.text()).toContain('总览')

    wrapper.unmount()
  })

  it('displays skip-to-content link, data freshness badge, ErrorBanner retry, and SSE status', async () => {
    const listeners = new Map<string, (evt: MessageEvent) => void>()
    const mockSource = {
      onopen: null as (() => void) | null,
      onerror: null as (() => void) | null,
      addEventListener: vi.fn((type: string, cb: (evt: MessageEvent) => void) => {
        listeners.set(type, cb)
      }),
      close: vi.fn(),
    }
    const EventSourceSpy = vi.fn(() => mockSource)
    vi.stubGlobal('EventSource', EventSourceSpy)

    const { wrapper } = await mountShell('member')
    expect(wrapper.find('.cp-skip-link').text()).toContain('跳至主要内容')
    expect(wrapper.get('[data-testid="data-freshness-badge"]').text()).toContain('数据更新')
    expect(wrapper.get('[data-testid="sse-status-badge"]').text()).toContain('连接中')

    mockSource.onopen?.()
    await nextTick()
    expect(wrapper.get('[data-testid="sse-status-badge"]').text()).toContain('实时更新')

    const retryFn = vi.fn().mockResolvedValue(undefined)
    setGlobalError(
      new ApiError({
        status: 503,
        code: 'UPSTREAM_UNAVAILABLE',
        message: '上游暂时不可用',
        requestId: 'req_abc_123',
        retryable: true,
      }),
      retryFn,
    )
    await nextTick()

    const banner = wrapper.get('[data-testid="global-error-banner"]')
    expect(banner.text()).toContain('UPSTREAM_UNAVAILABLE')
    expect(banner.text()).toContain('req_abc_123')

    await wrapper.get('[data-testid="error-retry-btn"]').trigger('click')
    expect(retryFn).toHaveBeenCalledTimes(1)

    vi.unstubAllGlobals()
    wrapper.unmount()
  })

  it('W1-10: collapsed sidebar (1024-1279px) allows mouse users to open flyouts and shows inactive reauth status in profile menu', async () => {
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: 1120,
    })
    const { wrapper } = await mountShell('member')
    await nextTick()

    expect(wrapper.classes()).toContain('cp-shell-collapsed')

    // Mouse hover opens flyout in collapsed sidebar
    const accountsRow = wrapper.get('[data-section-id="accounts"] .cp-nav-row')
    await accountsRow.trigger('mouseenter')
    await nextTick()
    expect(wrapper.find('[data-testid="nav-flyout-accounts"]').exists()).toBe(true)

    // Click expand button also works in collapsed mode
    await wrapper.get('[data-testid="nav-expand-compute"]').trigger('click')
    await nextTick()
    expect(wrapper.find('[data-testid="nav-flyout-compute"]').exists()).toBe(true)

    // Profile menu shows explicit inactive reauth status when not reauthenticated
    await wrapper.get('[data-testid="profile-menu-trigger"]').trigger('click')
    await nextTick()
    expect(wrapper.find('[data-testid="reauth-active-badge"]').exists()).toBe(false)
    expect(wrapper.get('[data-testid="reauth-inactive-badge"]').text()).toContain('重认证')

    wrapper.unmount()
  })
})
