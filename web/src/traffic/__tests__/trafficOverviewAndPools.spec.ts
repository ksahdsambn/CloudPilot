import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import TrafficOverviewView from '../views/TrafficOverviewView.vue'
import TrafficPoolsView from '../views/TrafficPoolsView.vue'
import TrafficPoolDetailView from '../views/TrafficPoolDetailView.vue'
import {
  getRegionalAllowanceInfo,
  hasStopThenHigherDestroyTrap,
  isHalfAllowanceRegion,
  isPercentTierBreached,
  unitToBytes,
  validateTiersAscending,
} from '../helpers'
import {
  adminUser,
  memberUser,
  readonlyUser,
  sampleInstanceTrafficSummary,
  sampleInstances,
  sampleOverview,
  samplePoolLedger,
  samplePools,
  sampleRules,
  sampleTrafficBuckets,
  sampleUserSummary,
} from './fixtures'

vi.mock('@/charts/echarts', () => ({
  loadECharts: vi.fn(async () => ({
    init: () => ({
      setOption: vi.fn(),
      resize: vi.fn(),
      dispose: vi.fn(),
    }),
  })),
}))

function makeTestRouter(initialPath = '/traffic') {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  void router.push(initialPath)
  return router
}

function mockTrafficGetRoutes() {
  return vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
    if (path === '/api/v1/overview') return sampleOverview as never
    if (path === '/api/v1/instances') return { items: sampleInstances, pagination: {} } as never
    if (path === '/api/v1/traffic/me/summary') return sampleUserSummary as never
    if (path === '/api/v1/traffic/users/{user_id}/summary') return sampleUserSummary as never
    if (path === '/api/v1/traffic/breaker-locks') return { items: [], pagination: {} } as never
    if (path === '/api/v1/destruction-countdowns') return { items: [], pagination: {} } as never
    if (path === '/api/v1/traffic/pools') return { items: samplePools, pagination: {} } as never
    if (path === '/api/v1/traffic/pools/{id}') return samplePools[0] as never
    if (path === '/api/v1/traffic/pools/{id}/ledger') {
      return { items: samplePoolLedger, pagination: {} } as never
    }
    if (path === '/api/v1/users') return { items: [adminUser, memberUser], pagination: {} } as never
    if (path === '/api/v1/traffic/instances/{id}') return sampleInstanceTrafficSummary as never
    if (path === '/api/v1/traffic/instances/{id}/buckets') {
      return { items: sampleTrafficBuckets, pagination: {} } as never
    }
    if (path === '/api/v1/traffic/rules') return { items: sampleRules, pagination: {} } as never
    return {} as never
  })
}

describe('Traffic Helpers, Overview & Shared Pools', () => {
  const mounted: VueWrapper[] = []

  function trackMount<T extends VueWrapper>(w: T): T {
    mounted.push(w)
    return w
  }

  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    while (mounted.length > 0) {
      mounted.pop()?.unmount()
    }
    resetAuthStoreForTest()
    vi.restoreAllMocks()
  })

  it('computes wide-integer basis-points thresholds, units, ascending rules, and half-allowance regions accurately', () => {
    expect(unitToBytes(2, 'GB')).toBe(2_000_000_000)
    expect(unitToBytes(2, 'GiB')).toBe(2 * 1024 ** 3)
    expect(isPercentTierBreached(850_000_000_000, 1_000_000_000_000, 0, 8500)).toBe(true)
    expect(isPercentTierBreached(849_999_999_999, 1_000_000_000_000, 0, 8500)).toBe(false)
    expect(isPercentTierBreached(900_000_000_000, 1_000_000_000_000, 100_000_000_000, 9500)).toBe(true)

    expect(
      validateTiersAscending([
        {
          tier_order: 1,
          threshold_kind: 'percent_bps',
          threshold_value: 9000,
          reserve_bytes: 0,
          action_mode: 'notify_only',
        },
        {
          tier_order: 2,
          threshold_kind: 'percent_bps',
          threshold_value: 8500,
          reserve_bytes: 0,
          action_mode: 'stop',
        },
      ]).length,
    ).toBeGreaterThan(0)

    expect(
      hasStopThenHigherDestroyTrap([
        {
          tier_order: 1,
          threshold_kind: 'percent_bps',
          threshold_value: 9000,
          reserve_bytes: 0,
          action_mode: 'stop',
        },
        {
          tier_order: 2,
          threshold_kind: 'percent_bps',
          threshold_value: 9500,
          reserve_bytes: 0,
          action_mode: 'destroy_notify',
        },
      ]),
    ).toBe(true)

    expect(isHalfAllowanceRegion('ap-southeast-2')).toBe(true)
    expect(isHalfAllowanceRegion('ap-east-1')).toBe(true)
    expect(isHalfAllowanceRegion('us-west-2')).toBe(false)
    expect(getRegionalAllowanceInfo('ap-southeast-2').badgeLabel).toContain('50%')
    expect(getRegionalAllowanceInfo('us-west-2').badgeLabel).toContain('100%')
  })

  it('TrafficOverviewView renders 3-level ledger, ECharts curve, control definition & gap warning for super_admin', async () => {
    setAuthenticatedUser(adminUser)
    const getSpy = mockTrafficGetRoutes()
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({
      job_id: 'job_ref_1',
      status: 'queued',
      status_url: '/api/v1/jobs/job_ref_1',
      message: '已进入采集队列',
    } as never)

    const router = makeTestRouter('/traffic')
    await router.isReady()

    const wrapper = trackMount(mount(TrafficOverviewView, {
      global: { plugins: [router] },
    }))
    await flushPromises()

    expect(getSpy).toHaveBeenCalledWith('/api/v1/traffic/pools', expect.anything())
    expect(wrapper.find('[data-testid="control-definition-banner"]').text()).toContain(
      '非 AWS 实时精确账单',
    )
    expect(wrapper.find('[data-testid="admin-pools-summary-card"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="user-ledger-card"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="stale-gap-warning"]').exists()).toBe(true)
    expect(
      wrapper.find('[data-testid="traffic-echarts-container"]').attributes('data-chart-ready'),
    ).toBe('true')

    await wrapper.find('[data-testid="manual-refresh-btn"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith('/api/v1/traffic/instances/{id}/refresh', {
      params: { path: { id: 'inst_syd_1' } },
    })
  })

  it('TrafficOverviewView enforces member & readonly visibility boundaries', async () => {
    setAuthenticatedUser(memberUser)
    const getSpy = mockTrafficGetRoutes()
    const router = makeTestRouter('/traffic')
    await router.isReady()

    const memberWrapper = trackMount(mount(TrafficOverviewView, {
      global: { plugins: [router] },
    }))
    await flushPromises()

    expect(getSpy).not.toHaveBeenCalledWith('/api/v1/traffic/pools', expect.anything())
    expect(memberWrapper.find('[data-testid="non-admin-pool-note"]').exists()).toBe(true)
    expect(
      (memberWrapper.find('[data-testid="manual-refresh-btn"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(false)

    memberWrapper.unmount()
    setAuthenticatedUser(readonlyUser)
    const roWrapper = trackMount(mount(TrafficOverviewView, {
      global: { plugins: [router] },
    }))
    await flushPromises()

    const refreshBtn = roWrapper.find('[data-testid="manual-refresh-btn"]')
      .element as HTMLButtonElement
    expect(refreshBtn.disabled).toBe(true)
    expect(roWrapper.find('[data-testid="disabled-action-reason"]').text()).toContain('readonly')
  })

  it('TrafficPoolsView shows half-allowance vs full-allowance and blocks non-admin', async () => {
    setAuthenticatedUser(memberUser)
    const router = makeTestRouter('/traffic/pools')
    await router.isReady()

    const memberWrapper = trackMount(mount(TrafficPoolsView, { global: { plugins: [router] } }))
    await flushPromises()
    expect(memberWrapper.find('[data-testid="pools-forbidden-notice"]').exists()).toBe(true)

    memberWrapper.unmount()
    setAuthenticatedUser(adminUser)
    mockTrafficGetRoutes()
    const adminWrapper = trackMount(mount(TrafficPoolsView, { global: { plugins: [router] } }))
    await flushPromises()

    expect(adminWrapper.find('[data-testid="pool-row-pool_syd_nano"]').text()).toContain('50% 半额区域')
    expect(adminWrapper.find('[data-testid="pool-row-pool_usw2_nano"]').text()).toContain('100% 全额区域')
  })

  it('TrafficPoolDetailView grants TrafficPoolAutoDestroyGrant with reauth + X-Confirmation-Token', async () => {
    setAuthenticatedUser(adminUser)
    mockTrafficGetRoutes()

    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/confirmations') {
        return {
          confirmation_token: 'ctok_pool_grant_1',
          expires_at: '2026-12-31T20:00:00Z',
        } as never
      }
      return {} as never
    })
    const patchSpy = vi.spyOn(apiClient, 'patch').mockResolvedValue({
      ...sampleRules[1],
      authorized_instance_ids: ['inst_syd_1'],
    } as never)

    const router = makeTestRouter('/traffic/pools/pool_syd_nano')
    await router.isReady()

    const wrapper = trackMount(mount(TrafficPoolDetailView, {
      global: { plugins: [router] },
    }))
    await flushPromises()

    expect(wrapper.find('[data-testid="regional-allowance-indicator"]').text()).toContain(
      '50% 半额区域',
    )
    expect(wrapper.find('[data-testid="pool-ledger-events-card"]').text()).toContain(
      '删除旧实例，保留当月已用流量不清零',
    )

    await wrapper.find('[data-testid="grant-autodestroy-btn-inst_syd_1"]').trigger('click')
    await flushPromises()

    const confirmInput = wrapper.find('[data-testid="confirm-phrase-input"]')
    await confirmInput.setValue('悉尼节点-01')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith('/api/v1/auth/confirmations', expect.anything())
      expect(patchSpy).toHaveBeenCalledWith(
        '/api/v1/traffic/rules/{id}',
        expect.objectContaining({
          params: { path: { id: 'rule_pool_syd' } },
          confirmationToken: 'ctok_pool_grant_1',
          body: expect.objectContaining({
            authorized_instance_ids: ['inst_syd_1'],
          }),
        }),
      )
    })
  })
})
