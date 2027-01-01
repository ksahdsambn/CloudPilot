import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import OverviewView from '../views/OverviewView.vue'
import SearchView from '../views/SearchView.vue'
import {
  adminUser,
  memberUser,
  readonlyUser,
  sampleOverviewResponse,
  sampleSearchResponse,
} from './fixtures'

const mockSetOption = vi.fn()
const mockDispose = vi.fn()

vi.mock('@/charts/echarts', () => ({
  loadECharts: vi.fn(async () => ({
    init: vi.fn(() => ({
      setOption: mockSetOption,
      resize: vi.fn(),
      dispose: mockDispose,
    })),
  })),
}))

function makeTestRouter(initialPath = '/overview') {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  void router.push(initialPath)
  return router
}

describe('OverviewView & SearchView (3-role visibility, ECharts, Search)', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
    mockSetOption.mockClear()
    mockDispose.mockClear()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
  })

  it('OverviewView renders global/personal switch & ECharts for super_admin and cancels countdown', async () => {
    setAuthenticatedUser(adminUser)
    const router = makeTestRouter('/overview')
    await router.isReady()

    const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValue(sampleOverviewResponse as never)
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({ cancelled: true } as never)

    const wrapper = mount(OverviewView, { global: { plugins: [router] } })
    await flushPromises()

    expect(getSpy).toHaveBeenCalledWith('/api/v1/overview', { params: { query: { scope: 'global' } } })
    expect(wrapper.find('[data-testid="overview-scope-global"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="overview-scope-personal"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="stat-total"]').text()).toContain('6')
    expect(mockSetOption).toHaveBeenCalled()

    await wrapper.find('[data-testid="chart-tab-cost"]').trigger('click')
    await flushPromises()
    expect(mockSetOption).toHaveBeenCalledTimes(2)

    await wrapper.find('[data-testid="cancel-countdown-cd_1"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith('/api/v1/destruction-countdowns/{id}/cancel', {
      params: { path: { id: 'cd_1' } },
    })

    wrapper.unmount()
    expect(mockDispose).toHaveBeenCalled()
  })

  it('OverviewView renders personal dashboard without admin toggle for member and disables countdown cancel for readonly', async () => {
    setAuthenticatedUser(memberUser)
    const router = makeTestRouter('/overview')
    await router.isReady()

    const getSpy = vi
      .spyOn(apiClient, 'get')
      .mockResolvedValue({ ...sampleOverviewResponse, scope: 'personal' } as never)

    const memberWrapper = mount(OverviewView, { global: { plugins: [router] } })
    await flushPromises()

    expect(getSpy).toHaveBeenCalledWith('/api/v1/overview', { params: { query: { scope: 'personal' } } })
    expect(memberWrapper.find('[data-testid="overview-scope-global"]').exists()).toBe(false)
    expect(memberWrapper.find('[data-testid="cancel-countdown-cd_1"]').exists()).toBe(true)
    memberWrapper.unmount()

    // Switch to readonly
    setAuthenticatedUser(readonlyUser)
    const roWrapper = mount(OverviewView, { global: { plugins: [router] } })
    await flushPromises()

    expect(roWrapper.find('[data-testid="overview-scope-global"]').exists()).toBe(false)
    expect(roWrapper.find('[data-testid="cancel-countdown-cd_1"]').exists()).toBe(false)
    expect(roWrapper.find('[data-testid="disabled-action-reason"]').text()).toContain('只读角色')
    roWrapper.unmount()
  })

  it('OverviewView never coerces missing/permission_denied cost values to zero', async () => {
    setAuthenticatedUser(memberUser)
    const router = makeTestRouter('/overview')
    await router.isReady()

    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      ...sampleOverviewResponse,
      scope: 'personal',
      cost_summary: {
        period: 'current_month',
        availability: 'permission_denied',
        availability_note: 'AWS IAM 缺少 ce:GetCostAndUsage 权限',
        currency_summaries: [],
        daily_trend: [],
        updated_at: null,
      },
      credits_summary: {
        availability: 'unavailable',
        availability_note: 'Billing API 暂不可用',
        credits: [],
        updated_at: null,
      },
    } as never)

    const wrapper = mount(OverviewView, { global: { plugins: [router] } })
    await flushPromises()

    expect(wrapper.find('[data-testid="overview-cost-status"]').text()).toContain('无账单查询权限')
    expect(wrapper.find('[data-testid="overview-cost-empty"]').exists()).toBe(true)
    wrapper.unmount()
  })

  it('SearchView supports / and Cmd+K focus, type filters, highlighting, and role-scoped user filter', async () => {
    setAuthenticatedUser(adminUser)
    const router = makeTestRouter('/search')
    await router.isReady()

    const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValue(sampleSearchResponse as never)
    const wrapper = mount(SearchView, {
      attachTo: document.body,
      global: { plugins: [router] },
    })
    await flushPromises()

    // Admin sees user filter
    expect(wrapper.find('[data-testid="search-filter-user"]').exists()).toBe(true)

    const inputEl = wrapper.find('[data-testid="search-input"]').element as HTMLInputElement
    window.dispatchEvent(new KeyboardEvent('keydown', { key: '/' }))
    expect(document.activeElement).toBe(inputEl)

    inputEl.blur()
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true }))
    expect(document.activeElement).toBe(inputEl)

    await wrapper.find('[data-testid="search-input"]').setValue('tokyo')
    await wrapper.find('[data-testid="search-form"]').trigger('submit')
    await flushPromises()

    expect(getSpy).toHaveBeenCalledWith('/api/v1/search', {
      params: { query: { q: 'tokyo', limit: 50 } },
    })
    expect(wrapper.findAll('mark.cp-search-highlight').length).toBeGreaterThan(0)
    expect(wrapper.find('[data-testid="search-link-inst_tokyo_1"]').attributes('href')).toContain(
      '/instances/inst_tokyo_1',
    )

    // Filter by dns_binding
    await wrapper.find('[data-testid="search-filter-dns_binding"]').trigger('click')
    expect(wrapper.find('[data-testid="search-result-dns_tokyo_1"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="search-result-inst_tokyo_1"]').exists()).toBe(false)
    wrapper.unmount()

    // Member & readonly must NOT see user filter or user results
    setAuthenticatedUser(readonlyUser)
    const roWrapper = mount(SearchView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roWrapper.find('[data-testid="search-filter-user"]').exists()).toBe(false)
    await roWrapper.find('[data-testid="search-input"]').setValue('tokyo')
    await roWrapper.find('[data-testid="search-form"]').trigger('submit')
    await flushPromises()
    expect(roWrapper.find('[data-testid="search-result-usr_tokyo_ops"]').exists()).toBe(false)
    expect(roWrapper.find('[data-testid="search-result-inst_tokyo_1"]').exists()).toBe(true)
    roWrapper.unmount()
  })
})
