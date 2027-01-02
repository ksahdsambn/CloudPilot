import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { defineComponent, nextTick } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'
import type { ApiSchemas } from '@/api/client'
import AccessModal from '@/access/components/AccessModal.vue'
import AutomationModal from '@/automation/components/AutomationModal.vue'
import ComputeModal from '@/compute/components/ComputeModal.vue'
import InstanceCard from '@/compute/components/InstanceCard.vue'
import InstanceSummaryCard from '@/compute/components/InstanceSummaryCard.vue'
import IntegrationsModal from '@/integrations/components/IntegrationsModal.vue'
import AppLayout from '../AppLayout.vue'
import EmptyState from '../EmptyState.vue'
import ForbiddenView from '../ForbiddenView.vue'
import NotFoundView from '../NotFoundView.vue'
import PageHeader from '../PageHeader.vue'
import ReauthPromptModal from '../ReauthPromptModal.vue'
import ShellRoot from '../ShellRoot.vue'
import { markDataFresh, resetAuthStoreForTest, setAuthenticatedUser } from '../authStore'
import { routes } from '@/router'

async function makeRouter(path = '/instances') {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  await router.push(path)
  await router.isReady()
  return router
}

describe('PageHeader, EmptyState, ForbiddenView, NotFoundView', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
    document.body.innerHTML = ''
  })

  it('renders PageHeader with count, back link, actions, and deduplicates SSE badge inside AppLayout', async () => {
    const router = await makeRouter('/instances/inst_1')
    setAuthenticatedUser({
      id: 'u_member',
      username: 'member',
      email: 'member@example.com',
      display_name: '成员',
      role: 'member',
      disabled: false,
      totp_enabled: false,
      passkey_count: 0,
      timezone: 'Asia/Shanghai',
      created_at: '2026-12-31T00:00:00Z',
    })
    markDataFresh('2026-12-31T10:30:00Z')

    const Host = defineComponent({
      components: { AppLayout, PageHeader },
      template: `
        <AppLayout>
          <PageHeader
            title="服务器"
            :count="24"
            back-to="/overview"
            back-label="总览"
            breadcrumb="服务器"
            :show-search-link="true"
            :show-bell-link="true"
          >
            <template #actions>
              <button type="button" data-testid="test-action-btn">创建服务器</button>
            </template>
          </PageHeader>
        </AppLayout>
      `,
    })

    const wrapper = mount(Host, {
      attachTo: document.body,
      global: { plugins: [router] },
    })
    await nextTick()

    expect(wrapper.findAll('[data-testid="sse-status-badge"]')).toHaveLength(1)
    expect(wrapper.findAll('[data-testid="data-freshness-badge"]')).toHaveLength(0)
    expect(wrapper.get('h1').text()).toBe('服务器')
    expect(wrapper.get('[data-testid="page-header-count"]').text()).toBe('24')
    expect(wrapper.get('[data-testid="header-search-link"]').attributes('href')).toBe('/search')
    expect(wrapper.get('[data-testid="header-bell-link"]').attributes('href')).toBe('/notifications/history')
    expect(wrapper.get('[data-testid="test-action-btn"]').text()).toBe('创建服务器')

    const statusBtn = wrapper.get('[data-testid="sse-status-badge"]')
    expect(statusBtn.attributes('aria-expanded')).toBe('false')
    expect(wrapper.find('[role="dialog"]').exists()).toBe(false)
    await statusBtn.trigger('click')
    expect(statusBtn.attributes('aria-expanded')).toBe('true')
    expect(wrapper.find('[role="dialog"]').exists()).toBe(true)
    expect(wrapper.get('[data-testid="data-freshness-badge"]').text()).toContain('数据更新')

    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    await nextTick()
    expect(statusBtn.attributes('aria-expanded')).toBe('false')
    expect(wrapper.find('[role="dialog"]').exists()).toBe(false)

    wrapper.unmount()
  })

  it('suppresses AppLayout fallback status strip even when PageHeader has showLiveStatus=false', async () => {
    const router = await makeRouter('/instances/inst_1')
    setAuthenticatedUser({
      id: 'u_member',
      username: 'member',
      email: 'member@example.com',
      display_name: '成员',
      role: 'member',
      disabled: false,
      totp_enabled: false,
      passkey_count: 0,
      timezone: 'Asia/Shanghai',
      created_at: '2026-12-31T00:00:00Z',
    })

    const Host = defineComponent({
      components: { AppLayout, PageHeader },
      template: `
        <AppLayout>
          <PageHeader
            title="web-01"
            back-to="/instances"
            back-label="服务器"
            breadcrumb="实例详情"
            :show-live-status="false"
          />
        </AppLayout>
      `,
    })

    const wrapper = mount(Host, {
      attachTo: document.body,
      global: { plugins: [router] },
    })
    await nextTick()

    expect(wrapper.find('.cp-fallback-status-strip').exists()).toBe(false)
    expect(wrapper.find('[data-testid="sse-status-badge"]').exists()).toBe(false)

    wrapper.unmount()
  })

  it('renders EmptyState with icon, title, description, and actions slot', () => {
    const wrapper = mount(EmptyState, {
      props: {
        title: '暂无服务器',
        description: '当前账号下还没有纳管的云主机。',
        icon: 'instances',
      },
      slots: {
        actions: '<button type="button" data-testid="empty-create-btn">创建服务器</button>',
      },
    })

    expect(wrapper.get('[data-testid="empty-state"]').text()).toContain('暂无服务器')
    expect(wrapper.get('[data-testid="empty-state"]').text()).toContain('当前账号下还没有纳管的云主机')
    expect(wrapper.get('[data-testid="empty-create-btn"]').text()).toBe('创建服务器')
  })

  it('hides authenticated links in NotFoundView for anonymous users and shows them for signed-in users', async () => {
    const router = await makeRouter('/unknown-path')

    const anonWrapper = mount(NotFoundView, {
      global: { plugins: [router] },
    })
    expect(anonWrapper.text()).toContain('404')
    expect(anonWrapper.find('a[href="/login"]').exists()).toBe(true)
    expect(anonWrapper.find('a[href="/overview"]').exists()).toBe(false)
    expect(anonWrapper.find('a[href="/search"]').exists()).toBe(false)
    anonWrapper.unmount()

    setAuthenticatedUser({
      id: 'u_member',
      username: 'member',
      email: 'member@example.com',
      display_name: '成员',
      role: 'member',
      disabled: false,
      totp_enabled: false,
      passkey_count: 0,
      timezone: 'Asia/Shanghai',
      created_at: '2026-12-31T00:00:00Z',
    })

    const authedWrapper = mount(NotFoundView, {
      global: { plugins: [router] },
    })
    expect(authedWrapper.find('a[href="/overview"]').exists()).toBe(true)
    expect(authedWrapper.find('a[href="/search"]').exists()).toBe(true)
    authedWrapper.unmount()
  })

  it('renders ForbiddenView with current role label and recovery links', async () => {
    const router = await makeRouter('/403')
    setAuthenticatedUser({
      id: 'u_ro',
      username: 'reader',
      email: 'reader@example.com',
      display_name: '只读',
      role: 'readonly',
      disabled: false,
      totp_enabled: false,
      passkey_count: 0,
      timezone: 'Asia/Shanghai',
      created_at: '2026-12-31T00:00:00Z',
    })

    const wrapper = mount(ForbiddenView, {
      global: { plugins: [router] },
    })
    expect(wrapper.get('[data-testid="forbidden-view"]').text()).toContain('只读用户')
    expect(wrapper.find('a[href="/overview"]').exists()).toBe(true)
    expect(wrapper.find('a[href="/settings/quotas"]').exists()).toBe(true)
  })

  it('W1-01: ShellRoot isolates anonymous 404 in public layout without AppLayout chrome, while signed-in 404 uses AppLayout', async () => {
    const anonRouter = await makeRouter('/does-not-exist-anonymous')
    const anonWrapper = mount(ShellRoot, {
      attachTo: document.body,
      global: { plugins: [anonRouter] },
    })
    await nextTick()

    expect(anonWrapper.find('.cp-public-wrap').exists()).toBe(true)
    expect(anonWrapper.find('[data-testid="not-found-view"]').exists()).toBe(true)
    expect(anonWrapper.find('[data-testid="primary-sidebar"]').exists()).toBe(false)
    expect(anonWrapper.find('[data-testid="sse-status-badge"]').exists()).toBe(false)
    expect(anonWrapper.find('a[href="/overview"]').exists()).toBe(false)
    expect(anonWrapper.find('a[href="/search"]').exists()).toBe(false)
    expect(anonWrapper.find('a[href="/notifications/history"]').exists()).toBe(false)
    expect(anonWrapper.find('a[href="/login"]').exists()).toBe(true)
    anonWrapper.unmount()

    setAuthenticatedUser({
      id: 'u_member',
      username: 'member',
      email: 'member@example.com',
      display_name: '成员',
      role: 'member',
      disabled: false,
      totp_enabled: false,
      passkey_count: 0,
      timezone: 'Asia/Shanghai',
      created_at: '2026-12-31T00:00:00Z',
    })
    const authedRouter = await makeRouter('/does-not-exist-authed')
    const authedWrapper = mount(ShellRoot, {
      attachTo: document.body,
      global: { plugins: [authedRouter] },
    })
    await nextTick()

    expect(authedWrapper.find('.cp-public-wrap').exists()).toBe(false)
    expect(authedWrapper.find('[data-testid="primary-sidebar"]').exists()).toBe(true)
    expect(authedWrapper.find('[data-testid="not-found-view"]').exists()).toBe(true)
    authedWrapper.unmount()
  })

  it('W1-02: all four domain modals register Escape listener and focus when mounted initially open', async () => {
    const cases = [
      { name: 'AccessModal', comp: AccessModal, target: document },
      { name: 'ComputeModal', comp: ComputeModal, target: document },
      { name: 'AutomationModal', comp: AutomationModal, target: window },
      { name: 'IntegrationsModal', comp: IntegrationsModal, target: document },
    ] as const

    for (const item of cases) {
      const wrapper = mount(item.comp, {
        attachTo: document.body,
        props: { open: true, title: `${item.name} 标题` },
        slots: { default: '<button type="button" data-testid="modal-inner-btn">操作</button>' },
      })
      await nextTick()
      await nextTick()

      const dialog = wrapper.get('[role="dialog"]').element
      expect(dialog.contains(document.activeElement)).toBe(true)

      item.target.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', cancelable: true }))
      await nextTick()
      expect(wrapper.emitted('close')).toHaveLength(1)
      wrapper.unmount()
    }
  })

  it('W1-03: PageHeader status popover always renders a refresh trigger even when SSE is connected', async () => {
    const router = await makeRouter('/overview')
    const refreshAction = vi.fn().mockResolvedValue(undefined)
    const wrapper = mount(PageHeader, {
      attachTo: document.body,
      props: { title: '总览', refreshAction },
      global: { plugins: [router] },
    })
    await nextTick()

    await wrapper.get('[data-testid="sse-status-badge"]').trigger('click')
    const refreshBtn = wrapper.get('[data-testid="sse-refresh-btn"]')
    expect(refreshBtn.text()).toContain('立即刷新')

    await refreshBtn.trigger('click')
    await flushPromises()
    expect(refreshAction).toHaveBeenCalledTimes(1)
    expect(wrapper.emitted('refresh')).toHaveLength(1)
    wrapper.unmount()
  })

  it('W1-04: ReauthPromptModal clears credentials on close, avoids dangling aria-describedby, and supports tablist arrow navigation', async () => {
    const wrapper = mount(ReauthPromptModal, {
      attachTo: document.body,
      props: { open: true, actionLabel: '敏感操作' },
    })
    await nextTick()

    const pwdInput = wrapper.get('[data-testid="reauth-password-input"]')
    expect(pwdInput.attributes('aria-describedby')).toBeUndefined()
    await pwdInput.setValue('SuperSecret!123')
    expect((pwdInput.element as HTMLInputElement).value).toBe('SuperSecret!123')

    // ArrowRight / End / Home / ArrowLeft keyboard navigation on tablist
    const tablist = wrapper.get('[role="tablist"]')
    await wrapper.get('[data-testid="reauth-tab-password"]').trigger('focus')
    await tablist.trigger('keydown', { key: 'ArrowRight' })
    await nextTick()
    expect(wrapper.get('[data-testid="reauth-tab-totp"]').attributes('aria-selected')).toBe('true')
    expect(wrapper.get('[data-testid="reauth-totp-input"]').attributes('aria-describedby')).toBeUndefined()
    await wrapper.get('[data-testid="reauth-totp-input"]').setValue('654321')

    await tablist.trigger('keydown', { key: 'End' })
    await nextTick()
    expect(wrapper.get('[data-testid="reauth-tab-passkey"]').attributes('aria-selected')).toBe('true')

    await tablist.trigger('keydown', { key: 'Home' })
    await nextTick()
    expect(wrapper.get('[data-testid="reauth-tab-password"]').attributes('aria-selected')).toBe('true')

    // Close modal -> credentials cleared immediately in memory
    await wrapper.get('[data-testid="reauth-cancel-btn"]').trigger('click')
    await wrapper.setProps({ open: false })
    await nextTick()
    await wrapper.setProps({ open: true })
    await nextTick()

    expect((wrapper.get('[data-testid="reauth-password-input"]').element as HTMLInputElement).value).toBe('')
    await wrapper.get('[data-testid="reauth-tab-totp"]').trigger('click')
    await nextTick()
    expect((wrapper.get('[data-testid="reauth-totp-input"]').element as HTMLInputElement).value).toBe('')
    wrapper.unmount()
  })

  it('W1-06: InstanceSummaryCard renders primary lock badge and InstanceCard only marks copied on clipboard success', async () => {
    const router = await makeRouter('/overview')
    const sampleInstance: ApiSchemas['InstanceSummary'] = {
      id: 'inst_locked_w1',
      generation: 2,
      account_id: 'acc_1',
      account_alias: '生产主账号-JP',
      owner_user_id: 'u_1',
      owner_username: 'member',
      region: 'ap-northeast-1',
      availability_zone: 'ap-northeast-1a',
      cloud_name: 'prod-tokyo-01',
      cloud_arn: 'arn:aws:lightsail:ap-northeast-1:123456789012:Instance/inst_locked_w1',
      alias: '东京核心节点',
      platform: 'linux',
      blueprint_id: 'ubuntu_22_04',
      bundle_id: 'nano_2_0',
      state: 'running',
      public_ipv4: '198.51.100.42',
      private_ipv4: '10.0.0.42',
      ipv6_addresses: [],
      ip_address_type: 'ipv4',
      is_static_ip: false,
      protection_locked: true,
      auto_destroy_authorized: false,
      active_lock_types: ['breaker', 'protection'],
      monitored: true,
      traffic_used_bytes: 512 * 1024 * 1024 * 1024,
      traffic_quota_bytes: 1024 * 1024 * 1024 * 1024,
      expires_at: null,
      tags: {},
      last_synced_at: '2026-12-31T00:00:00Z',
    }

    const summaryWrapper = mount(InstanceSummaryCard, {
      props: { instance: sampleInstance },
      global: { plugins: [router] },
    })
    const lockBadge = summaryWrapper.get('[data-testid="instance-summary-lock-badge"]')
    expect(lockBadge.attributes('title')).toBe('流量熔断锁')
    expect(lockBadge.text()).toContain('+1')
    summaryWrapper.unmount()

    // Clipboard failure shows manual selection notice and does NOT set copied state
    const writeTextFail = vi.fn().mockRejectedValue(new Error('Permission denied'))
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: writeTextFail },
    })
    const cardWrapper = mount(InstanceCard, {
      attachTo: document.body,
      props: { instance: sampleInstance },
      global: { plugins: [router] },
    })
    await cardWrapper.get('[data-testid="instance-copy-ip-btn"]').trigger('click')
    await flushPromises()
    expect(cardWrapper.get('[data-testid="instance-copy-ip-btn"]').classes()).not.toContain('is-copied')
    expect(cardWrapper.get('[data-testid="instance-copy-fallback"]').text()).toContain('198.51.100.42')
    expect(cardWrapper.emitted('copy-ip')).toBeUndefined()

    // Clipboard success sets copied state and emits copy-ip
    const writeTextOk = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: writeTextOk },
    })
    await cardWrapper.get('[data-testid="instance-copy-ip-btn"]').trigger('click')
    await flushPromises()
    expect(cardWrapper.get('[data-testid="instance-copy-ip-btn"]').classes()).toContain('is-copied')
    expect(cardWrapper.find('[data-testid="instance-copy-fallback"]').exists()).toBe(false)
    expect(cardWrapper.emitted('copy-ip')?.[0]).toEqual([{ id: 'inst_locked_w1', ip: '198.51.100.42' }])
    cardWrapper.unmount()
  })
})
