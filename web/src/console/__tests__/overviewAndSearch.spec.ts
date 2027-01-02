import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import {
  formatMoney,
  formatMoneyCompact,
  getJobStatusLabel,
  narrowOverviewPendingAlerts,
  narrowOverviewTrafficTrend,
} from '../helpers'
import OverviewView from '../views/OverviewView.vue'
import SearchView from '../views/SearchView.vue'
import {
  adminUser,
  memberUser,
  readonlyUser,
  sampleInstancesList,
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
      on: vi.fn(),
      dispatchAction: vi.fn(),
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

function mockOverviewAndInstances(opts?: {
  overview?: unknown
  instances?: unknown
  hasMore?: boolean
}) {
  return vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
    if (path === '/api/v1/overview') {
      return (opts?.overview ?? sampleOverviewResponse) as never
    }
    if (path === '/api/v1/instances') {
      return {
        items: opts?.instances ?? sampleInstancesList,
        pagination: {
          limit: 50,
          has_more: Boolean(opts?.hasMore),
          next_cursor: opts?.hasMore ? 'cur_next' : null,
          sort_by: 'created_at',
          sort_dir: 'desc',
        },
      } as never
    }
    throw new Error(`Unexpected GET ${String(path)}`)
  })
}

describe('OverviewView & SearchView (Type Guards, Scope Race Guard, Charts, Search)', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
    vi.stubGlobal(
      'IntersectionObserver',
      class {
        private cb: (entries: Array<{ isIntersecting: boolean; intersectionRatio: number }>) => void
        constructor(cb: (entries: Array<{ isIntersecting: boolean; intersectionRatio: number }>) => void) {
          this.cb = cb
        }
        observe() {
          this.cb([{ isIntersecting: true, intersectionRatio: 1 }])
        }
        disconnect() {}
      },
    )
    mockSetOption.mockClear()
    mockDispose.mockClear()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('narrowOverviewTrafficTrend & narrowOverviewPendingAlerts safely narrow unknown payloads without zero-filling nulls', () => {
    const trend = narrowOverviewTrafficTrend([
      { label: '01-01', date: '2027-01-01', bytes_in: 1024, bytes_out: 2048, completeness: 'complete' },
      { label: '01-02', date: '2027-01-02', bytes_in: null, bytes_out: null, completeness: 'missing' },
      { label: '01-03', date: '2027-01-03', bytes: 4096, completeness: 'partial' },
      { label: '01-04', date: '2027-01-04', bytes_in: 0, bytes_out: 0, completeness: 'complete' },
      null,
      'invalid',
    ])

    expect(trend).toHaveLength(4)
    expect(trend[0]).toMatchObject({ label: '01-01', bytesIn: 1024, bytesOut: 2048, isLegacyTotalOnly: false })
    // Null gaps must remain null, never coerced to 0
    expect(trend[1]).toMatchObject({ label: '01-02', bytesIn: null, bytesOut: null, qualityLabel: '采样缺失' })
    // Legacy bytes-only bucket marked as isLegacyTotalOnly
    expect(trend[2]).toMatchObject({ label: '01-03', bytesIn: null, bytesOut: null, totalBytes: 4096, isLegacyTotalOnly: true })
    // Real zero preserved as 0
    expect(trend[3]).toMatchObject({ label: '01-04', bytesIn: 0, bytesOut: 0 })

    const alerts = narrowOverviewPendingAlerts([
      { id: 'cd_1', countdown_id: 'cd_1', kind: 'destruction_countdown', severity: 'critical', title: '待销毁', message: '即将执行', route: '/traffic/countdowns' },
      { kind: 'circuit_breaker', severity: 'high', title: '熔断锁' },
      null,
    ])
    expect(alerts).toHaveLength(2)
    expect(alerts[0]).toMatchObject({ id: 'cd_1', countdownId: 'cd_1', severity: 'critical', route: '/traffic/countdowns' })
    expect(alerts[1]).toMatchObject({ id: 'alert-1', kind: 'circuit_breaker', title: '熔断锁' })
  })

  it('OverviewView renders global/personal switch & single shared listInstances call for super_admin, enforcing owner_user_id boundary', async () => {
    setAuthenticatedUser(adminUser)
    const router = makeTestRouter('/overview')
    await router.isReady()

    const getSpy = mockOverviewAndInstances()
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({ cancelled: true } as never)

    const wrapper = mount(OverviewView, { global: { plugins: [router] } })
    await flushPromises()

    // Global scope: /overview?scope=global and /instances WITHOUT owner_user_id
    expect(getSpy).toHaveBeenCalledWith('/api/v1/overview', { params: { query: { scope: 'global' } } })
    expect(getSpy).toHaveBeenCalledWith('/api/v1/instances', { params: { query: { limit: 50 } } })
    expect(wrapper.find('[data-testid="overview-scope-global"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="overview-scope-personal"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="stat-total"]').text()).toContain('6')
    expect(wrapper.find('[data-testid="overview-instances-heading"]').text()).toBe('服务器概览')
    expect(wrapper.find('[data-testid="overview-distribution-title"]').text()).toBe('资源分布')
    expect(wrapper.findAll('[data-testid="instance-summary-card"]')).toHaveLength(3)
    expect(mockSetOption).toHaveBeenCalled()

    // Switch to personal scope: passes owner_user_id = adminUser.id
    getSpy.mockClear()
    await wrapper.find('[data-testid="overview-scope-personal"]').trigger('click')
    await flushPromises()
    expect(getSpy).toHaveBeenCalledWith('/api/v1/overview', { params: { query: { scope: 'personal' } } })
    expect(getSpy).toHaveBeenCalledWith('/api/v1/instances', {
      params: { query: { limit: 50, owner_user_id: adminUser.id } },
    })
    expect(wrapper.find('[data-testid="overview-instances-heading"]').text()).toBe('我的服务器')

    // Cancel countdown
    await wrapper.find('[data-testid="cancel-countdown-cd_1"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith('/api/v1/destruction-countdowns/{id}/cancel', {
      params: { path: { id: 'cd_1' } },
    })

    wrapper.unmount()
    expect(mockDispose).toHaveBeenCalled()
  })

  it('OverviewView NEVER sends owner_user_id for member or readonly and disables countdown cancel for readonly', async () => {
    setAuthenticatedUser(memberUser)
    const router = makeTestRouter('/overview')
    await router.isReady()

    const getSpy = mockOverviewAndInstances({
      overview: { ...sampleOverviewResponse, scope: 'personal' },
      instances: [sampleInstancesList[1]],
    })

    const memberWrapper = mount(OverviewView, { global: { plugins: [router] } })
    await flushPromises()

    expect(getSpy).toHaveBeenCalledWith('/api/v1/overview', { params: { query: { scope: 'personal' } } })
    expect(getSpy).toHaveBeenCalledWith('/api/v1/instances', { params: { query: { limit: 50 } } })
    expect(memberWrapper.find('[data-testid="overview-scope-global"]').exists()).toBe(false)
    expect(memberWrapper.find('[data-testid="cancel-countdown-cd_1"]').exists()).toBe(true)
    memberWrapper.unmount()

    // Switch to readonly
    getSpy.mockClear()
    setAuthenticatedUser(readonlyUser)
    const roWrapper = mount(OverviewView, { global: { plugins: [router] } })
    await flushPromises()

    expect(getSpy).toHaveBeenCalledWith('/api/v1/instances', { params: { query: { limit: 50 } } })
    expect(roWrapper.find('[data-testid="overview-scope-global"]').exists()).toBe(false)
    expect(roWrapper.find('[data-testid="cancel-countdown-cd_1"]').exists()).toBe(false)
    expect(roWrapper.find('[data-testid="disabled-action-reason"]').text()).toContain('只读角色')
    roWrapper.unmount()
  })

  it('OverviewView shows 本页资源分布 when has_more is true, 已列出 50 条 when alerts >= 50, and falls back to 实例状态 on instance list error', async () => {
    setAuthenticatedUser(adminUser)
    const router = makeTestRouter('/overview')
    await router.isReady()

    const fiftyAlerts = Array.from({ length: 50 }, (_, idx) => ({
      id: `al_${idx}`,
      kind: 'circuit_breaker',
      severity: 'high',
      title: `告警 ${idx}`,
      message: '达到阈值',
    }))

    mockOverviewAndInstances({
      overview: { ...sampleOverviewResponse, pending_alerts: fiftyAlerts },
      hasMore: true,
    })

    const wrapper = mount(OverviewView, { global: { plugins: [router] } })
    await flushPromises()

    expect(wrapper.find('[data-testid="overview-distribution-title"]').text()).toBe('本页资源分布')
    expect(wrapper.find('[data-testid="pending-alerts-capped"]').text()).toContain('已列出 50 条')
    wrapper.unmount()

    // Fallback to 实例状态 horizontal bars when listInstances fails
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/overview') return sampleOverviewResponse as never
      if (path === '/api/v1/instances') throw new Error('Network failure')
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const fbWrapper = mount(OverviewView, { global: { plugins: [router] } })
    await flushPromises()
    expect(fbWrapper.find('[data-testid="overview-distribution-title"]').text()).toBe('实例状态')
    expect(fbWrapper.find('[data-testid="overview-status-fallback"]').text()).toContain('4 台')
    fbWrapper.unmount()
  })

  it('OverviewView discards out-of-order late responses when switching scope', async () => {
    setAuthenticatedUser(adminUser)
    const router = makeTestRouter('/overview')
    await router.isReady()

    let resolveGlobalOverview!: (val: unknown) => void
    let overviewCall = 0
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/overview') {
        overviewCall++
        if (overviewCall === 1) {
          return new Promise((resolve) => {
            resolveGlobalOverview = resolve
          }) as never
        }
        return {
          ...sampleOverviewResponse,
          scope: 'personal',
          instance_counts: { total: 2, running: 2, stopped: 0, locked: 0, pending_destruction: 0 },
        } as never
      }
      if (path === '/api/v1/instances') {
        return {
          items: [sampleInstancesList[0]],
          pagination: { limit: 50, has_more: false, next_cursor: null, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const wrapper = mount(OverviewView, { global: { plugins: [router] } })
    await flushPromises()

    // Switch to personal while initial global request is still pending
    await wrapper.find('[data-testid="overview-scope-personal"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="stat-total"]').text()).toContain('2')

    // Late global response arrives — must be discarded
    resolveGlobalOverview({
      ...sampleOverviewResponse,
      scope: 'global',
      instance_counts: { total: 99, running: 99, stopped: 0, locked: 0, pending_destruction: 0 },
    })
    await flushPromises()
    expect(wrapper.find('[data-testid="stat-total"]').text()).toContain('2')
    wrapper.unmount()
  })

  it('OverviewView never coerces missing/permission_denied cost values to zero', async () => {
    setAuthenticatedUser(memberUser)
    const router = makeTestRouter('/overview')
    await router.isReady()

    mockOverviewAndInstances({
      overview: {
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
      },
    })

    const wrapper = mount(OverviewView, { global: { plugins: [router] } })
    await flushPromises()

    expect(wrapper.find('[data-testid="stat-cost"]').text()).toContain('暂无账单')
    expect(wrapper.find('[data-testid="overview-cost-status"]').text()).toContain('无账单查询权限')
    expect(wrapper.find('[data-testid="overview-cost-empty"]').exists()).toBe(true)
    wrapper.unmount()
  })

  it('SearchView supports auto-focus, / and Cmd+K focus, grouped results, highlighting, and role-scoped user filter', async () => {
    setAuthenticatedUser(adminUser)
    const router = makeTestRouter('/search')
    await router.isReady()

    const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValue(sampleSearchResponse as never)
    const wrapper = mount(SearchView, {
      attachTo: document.body,
      global: { plugins: [router] },
    })
    await flushPromises()

    // Admin sees user filter and auto-focused input
    expect(wrapper.find('[data-testid="search-filter-user"]').exists()).toBe(true)
    const inputEl = wrapper.find('[data-testid="search-input"]').element as HTMLInputElement
    expect(document.activeElement).toBe(inputEl)

    inputEl.blur()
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

  it('OverviewView filters multi-currency daily_trend by selected currency, localizes job/alert labels, links job detail, and handles next_cursor & scope-mismatch fallback (N-01, N-02, N-03)', async () => {
    setAuthenticatedUser(adminUser)
    const router = makeTestRouter('/overview')
    await router.isReady()

    const multiCurrencyOverview = {
      ...sampleOverviewResponse,
      cost_summary: {
        ...sampleOverviewResponse.cost_summary,
        currency_summaries: [
          {
            currency: 'USD',
            current_month_spend: { amount_minor: 5_000, scale: 6, currency: 'USD' },
            last_month_spend: { amount_minor: 18_000_000, scale: 6, currency: 'USD' },
            lightsail_spend: { amount_minor: 20_000_000, scale: 6, currency: 'USD' },
            forecast_spend: { amount_minor: 31_000_000, scale: 6, currency: 'USD' },
            scope_note: 'USD 账单',
          },
          {
            currency: 'EUR',
            current_month_spend: { amount_minor: 12_500_000, scale: 6, currency: 'EUR' },
            last_month_spend: { amount_minor: 10_000_000, scale: 6, currency: 'EUR' },
            lightsail_spend: { amount_minor: 10_000_000, scale: 6, currency: 'EUR' },
            forecast_spend: { amount_minor: 15_000_000, scale: 6, currency: 'EUR' },
            scope_note: 'EUR 账单',
          },
        ],
        daily_trend: [
          { date: '2026-12-30', amount: { amount_minor: 1_200_000, scale: 6, currency: 'USD' } },
          { date: '2026-12-30', amount: { amount_minor: 9_900_000, scale: 6, currency: 'EUR' } },
          { date: '2026-12-31', amount: { amount_minor: 500, scale: 6, currency: 'USD' } },
        ],
      },
      recent_jobs: [
        ...sampleOverviewResponse.recent_jobs,
        {
          ...sampleOverviewResponse.recent_jobs[0]!,
          id: 'job_unknown',
          job_type: 'instance.destroy',
          status: 'unknown_outcome' as const,
        },
      ],
    }

    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/overview') return multiCurrencyOverview as never
      if (path === '/api/v1/instances') {
        return {
          items: sampleInstancesList,
          pagination: {
            limit: 50,
            has_more: false,
            next_cursor: 'cur_only_next',
            sort_by: 'created_at',
            sort_dir: 'desc',
          },
        } as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const wrapper = mount(OverviewView, { global: { plugins: [router] } })
    await flushPromises()

    // N-03: next_cursor alone triggers 本页资源分布
    expect(wrapper.find('[data-testid="overview-distribution-title"]').text()).toBe('本页资源分布')

    // N-02: Chinese job status labels + job detail links + localized alert badge
    expect(getJobStatusLabel('waiting_cloud')).toBe('等待云端')
    expect(getJobStatusLabel('waiting_verification')).toBe('等待复核')
    expect(getJobStatusLabel('retrying')).toBe('退避重试')
    expect(wrapper.find('[data-testid="overview-job-status-job_1"]').text()).toBe('已成功')
    expect(wrapper.find('[data-testid="overview-job-status-job_unknown"]').text()).toBe('结果未知')
    expect(wrapper.find('[data-testid="overview-job-link-job_1"]').attributes('href')).toContain(
      '/automation/jobs/job_1',
    )
    expect(wrapper.find('[data-testid="overview-alerts-list"]').text()).toContain('高危')
    expect(wrapper.find('[data-testid="overview-alerts-list"]').text()).not.toContain('>high<')

    // N-05: Small non-zero USD value displayed without truncating to $0.00, and localized period subtitle
    expect(wrapper.find('[data-testid="stat-cost"]').text()).toBe('$0.005')
    expect(wrapper.find('[data-testid="stat-cost-period"]').text()).toBe('本月累计')
    expect(formatMoney({ amount_minor: 500, scale: 6, currency: 'USD' })).toBe('USD 0.0005')
    expect(formatMoneyCompact({ amount_minor: 1, scale: 6, currency: 'USD' })).toBe('$0.000001')

    // N-01: Expand daily cost chart — only USD items included initially, switching to EUR filters to EUR only
    await wrapper.find('[data-testid="overview-toggle-daily-cost"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('.cp-cost-currency-hint').text()).toContain('USD')
    const eurBtn = wrapper.findAll('.cp-kpi-currency-btn').find((b) => b.text() === 'EUR')
    expect(eurBtn).toBeDefined()
    await eurBtn!.trigger('click')
    await flushPromises()
    expect(wrapper.find('.cp-cost-currency-hint').text()).toContain('EUR')

    // N-03: Personal scope passes owner_user_id on 查看全部 and falls back to 实例状态 when backend returns mismatched owner
    await wrapper.find('[data-testid="overview-scope-personal"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="overview-view-all-instances"]').attributes('href')).toContain(
      `owner_user_id=${adminUser.id}`,
    )
    // sampleInstancesList includes inst_2 owned by usr_member_1, so instancesScopeVerified=false -> 实例状态 fallback
    expect(wrapper.find('[data-testid="overview-distribution-title"]').text()).toBe('实例状态')
    wrapper.unmount()
  })

  it('SearchView fires exactly one GET /api/v1/search per submit, discards stale responses, and supports ArrowDown/ArrowUp nav (N-04)', async () => {
    setAuthenticatedUser(adminUser)
    const router = makeTestRouter('/search')
    await router.isReady()

    let resolveFirst!: (val: unknown) => void
    let callCount = 0
    const getSpy = vi.spyOn(apiClient, 'get').mockImplementation(async (_path, opts) => {
      callCount++
      const q = (opts as { params?: { query?: { q?: string } } })?.params?.query?.q
      if (q === 'slow') {
        return new Promise((resolve) => {
          resolveFirst = resolve
        }) as never
      }
      return {
        ...sampleSearchResponse,
        query: q ?? 'tokyo',
      } as never
    })

    const wrapper = mount(SearchView, {
      attachTo: document.body,
      global: { plugins: [router] },
    })
    await flushPromises()

    // Single request on submit (no duplicate from router.replace + watch)
    await wrapper.find('[data-testid="search-input"]').setValue('tokyo')
    await wrapper.find('[data-testid="search-form"]').trigger('submit')
    await flushPromises()
    expect(getSpy).toHaveBeenCalledTimes(1)
    expect(callCount).toBe(1)

    // ArrowDown / ArrowUp navigation across result links
    const navLinks = wrapper.findAll('[data-search-nav="true"]')
    expect(navLinks.length).toBeGreaterThanOrEqual(2)
    await wrapper.find('[data-testid="search-input"]').trigger('keydown', { key: 'ArrowDown' })
    expect(document.activeElement).toBe(navLinks[0]!.element)
    await wrapper.find('[data-testid="search-results-list"]').trigger('keydown', { key: 'ArrowDown' })
    expect(document.activeElement).toBe(navLinks[1]!.element)
    await wrapper.find('[data-testid="search-results-list"]').trigger('keydown', { key: 'ArrowUp' })
    expect(document.activeElement).toBe(navLinks[0]!.element)

    // Stale-response sequence guard: submit slow query, then fast query, then resolve slow query late
    await wrapper.find('[data-testid="search-input"]').setValue('slow')
    await wrapper.find('[data-testid="search-form"]').trigger('submit')
    await flushPromises()

    await wrapper.find('[data-testid="search-input"]').setValue('fast')
    await wrapper.find('[data-testid="search-form"]').trigger('submit')
    await flushPromises()
    expect(wrapper.find('[data-testid="search-results-list"]').exists()).toBe(true)

    resolveFirst({
      query: 'slow',
      results: [
        {
          kind: 'instance',
          id: 'inst_stale_99',
          title: 'stale-box',
          subtitle: 'stale',
          route: '/instances/inst_stale_99',
        },
      ],
    })
    await flushPromises()
    expect(wrapper.find('[data-testid="search-result-inst_stale_99"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="search-result-inst_tokyo_1"]').exists()).toBe(true)
    wrapper.unmount()
  })
})
