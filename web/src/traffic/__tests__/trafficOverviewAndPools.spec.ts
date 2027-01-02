import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { ApiError, apiClient } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import TrafficOverviewView from '../views/TrafficOverviewView.vue'
import TrafficPoolsView from '../views/TrafficPoolsView.vue'
import TrafficPoolDetailView from '../views/TrafficPoolDetailView.vue'
import {
  formatHalfOpenBucketRange,
  getRegionalAllowanceInfo,
  hasStopThenHigherDestroyTrap,
  isHalfAllowanceRegion,
  isPercentTierBreached,
  mapTrafficBucketsToTrendPoints,
  safeQuotaPercent,
  unitToBytes,
  validateTiersAscending,
} from '../helpers'
import {
  adminUser,
  memberUser,
  readonlyUser,
  sampleCountdowns,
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
      on: vi.fn(),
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
  return vi.spyOn(apiClient, 'get').mockImplementation(async (path, opts) => {
    if (path === '/api/v1/auth/bootstrap/status') return { bootstrapped: true } as never
    if (path === '/api/v1/auth/me') return adminUser as never
    if (path === '/api/v1/overview') return sampleOverview as never
    if (path === '/api/v1/instances') return { items: sampleInstances, pagination: {} } as never
    if (path === '/api/v1/traffic/me/summary') {
      const q = (opts as { params?: { query?: { period?: string } } } | undefined)?.params?.query
      return { ...sampleUserSummary, period: q?.period ?? sampleUserSummary.period } as never
    }
    if (path === '/api/v1/traffic/users/{user_id}/summary') {
      return sampleUserSummary as never
    }
    if (path === '/api/v1/traffic/breaker-locks') return { items: [], pagination: {} } as never
    if (path === '/api/v1/destruction-countdowns') return { items: [], pagination: {} } as never
    if (path === '/api/v1/traffic/pools') return { items: samplePools, pagination: {} } as never
    if (path === '/api/v1/traffic/pools/{id}') {
      const id = (opts as { params?: { path?: { id?: string } } } | undefined)?.params?.path?.id
      return (samplePools.find((p) => p.id === id) ?? samplePools[0]) as never
    }
    if (path === '/api/v1/traffic/pools/{id}/ledger') {
      const id = (opts as { params?: { path?: { id?: string } } } | undefined)?.params?.path?.id
      if (id === 'pool_usw2_nano') {
        return {
          items: [
            {
              id: 'led_usw2_1',
              pool_id: 'pool_usw2_nano',
              instance_id: 'inst_us_2',
              event_type: 'create',
              delta_allowance_bytes: 1_000_000_000_000,
              delta_used_bytes: 0,
              note: '俄勒冈全额池事件',
              occurred_at: '2026-12-02T01:00:00Z',
            },
          ],
          pagination: {},
        } as never
      }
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

  it('computes wide-integer basis-points thresholds, units, ascending rules, half-allowance regions, and null-gap vs real-zero chart mapping', () => {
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

    // Null gap vs real zero & half-open interval mapping
    const points = mapTrafficBucketsToTrendPoints([
      {
        bucket_start: '2026-12-31T14:00:00Z',
        bucket_end: '2026-12-31T15:00:00Z',
        granularity_seconds: 3600,
        network_in_bytes: 0,
        network_out_bytes: 0,
        total_bytes: 0,
        status: 'valid',
      },
      {
        bucket_start: '2026-12-31T15:00:00Z',
        bucket_end: '2026-12-31T16:00:00Z',
        granularity_seconds: 3600,
        network_in_bytes: null,
        network_out_bytes: null,
        total_bytes: null,
        status: 'missing',
      },
    ])
    expect(points).toHaveLength(2)
    expect(points[0]!.bytesIn).toBe(0)
    expect(points[0]!.bytesOut).toBe(0)
    expect(points[0]!.timestamp).toBe(
      formatHalfOpenBucketRange('2026-12-31T14:00:00Z', '2026-12-31T15:00:00Z'),
    )
    expect(points[1]!.bytesIn).toBeNull()
    expect(points[1]!.bytesOut).toBeNull()
    expect(points[1]!.qualityLabel).toContain('缺失')

    // Denominator unknown hides progress bar
    expect(safeQuotaPercent(100, null)).toBeNull()
    expect(safeQuotaPercent(100, 0)).toBeNull()
    expect(safeQuotaPercent(50, 100)?.percentText).toBe('50.0%')
  })

  it('TrafficOverviewView renders 3-level ledger with independent headings, TrafficTrendChart, UTC cross-month switch, control definition & gap warning', async () => {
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

    expect(wrapper.find('[data-testid="page-header"]').exists()).toBe(true)
    expect(wrapper.findAll('h1')).toHaveLength(1)
    expect(getSpy).toHaveBeenCalledWith('/api/v1/traffic/pools', expect.anything())
    expect(wrapper.find('[data-testid="control-definition-banner"]').text()).toContain(
      '非 AWS 实时精确账单',
    )
    expect(wrapper.find('#l1-pools-heading').text()).toContain('一级账本')
    expect(wrapper.find('#l2-user-heading').text()).toContain('二级账本')
    expect(wrapper.find('#l3-instance-heading').text()).toContain('三级账本')
    expect(wrapper.find('[data-testid="stale-gap-warning"]').exists()).toBe(true)

    // TrafficTrendChart integration + expandable table + half-open intervals
    const chartWrap = wrapper.find('[data-testid="traffic-trend-chart-wrap"]')
    expect(chartWrap.exists()).toBe(true)
    expect(chartWrap.find('.cp-traffic-chart').exists()).toBe(true)
    expect(wrapper.find('[data-testid="bucket-details-table"]').text()).toContain(
      '[2026-12-31 15:00:00, 2026-12-31 16:00:00) UTC',
    )
    await wrapper.find('[data-testid="toggle-bucket-details-btn"]').trigger('click')
    expect(wrapper.find('[data-testid="bucket-details-table"]').exists()).toBe(false)

    // UTC cross-month switch updates user summary & shared pools period
    await wrapper.find('[data-testid="user-period-input"]').setValue('2027-01')
    await vi.waitFor(() => {
      expect(getSpy).toHaveBeenCalledWith('/api/v1/traffic/me/summary', {
        params: { query: { period: '2027-01' } },
      })
      expect(getSpy).toHaveBeenCalledWith('/api/v1/traffic/pools', {
        params: { query: { limit: 20, period: '2027-01' } },
      })
    })

    await wrapper.find('[data-testid="manual-refresh-btn"]').trigger('click')
    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith('/api/v1/traffic/instances/{id}/refresh', {
        params: { path: { id: 'inst_syd_1' } },
      })
      expect(wrapper.find('[data-testid="traffic-action-feedback"]').exists()).toBe(true)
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

    expect(adminWrapper.findAll('h1')).toHaveLength(1)
    expect(adminWrapper.find('[data-testid="pool-row-pool_syd_nano"]').text()).toContain('50% 半额区域')
    expect(adminWrapper.find('[data-testid="pool-row-pool_usw2_nano"]').text()).toContain('100% 全额区域')
  })

  it('TrafficPoolDetailView clears stale state across pool switches, grants with token, and reverts cleanly on failure', async () => {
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
    const patchSpy = vi
      .spyOn(apiClient, 'patch')
      .mockRejectedValueOnce(
        new ApiError({
          status: 409,
          code: 'RULE_CONFLICT',
          message: '规则版本冲突，未授予资格',
          requestId: 'req_pool_fail_1',
          retryable: false,
        }),
      )
      .mockResolvedValueOnce({
        ...sampleRules[1],
        authorized_instance_ids: ['inst_syd_1'],
      } as never)

    const router = makeTestRouter('/traffic/pools/pool_syd_nano')
    await router.isReady()

    const wrapper = trackMount(mount(TrafficPoolDetailView, {
      global: { plugins: [router] },
    }))
    await flushPromises()

    expect(wrapper.findAll('h1')).toHaveLength(1)
    expect(wrapper.find('[data-testid="regional-allowance-indicator"]').text()).toContain(
      '50% 半额区域',
    )
    expect(wrapper.find('[data-testid="pool-ledger-events-card"]').text()).toContain(
      '删除旧实例，保留当月已用流量不清零',
    )

    // 1. Grant fails -> reverts UI cleanly without showing granted
    await wrapper.find('[data-testid="grant-autodestroy-btn-inst_syd_1"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-phrase-input"]').setValue('悉尼节点-01')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="global-error-banner"]').text()).toContain('规则版本冲突')
      expect(wrapper.find('[data-testid="grant-status-inst_syd_1"]').text()).toContain('未授权')
    })

    // 2. Grant succeeds with confirmation token
    await wrapper.find('[data-testid="grant-autodestroy-btn-inst_syd_1"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-phrase-input"]').setValue('悉尼节点-01')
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
      expect(wrapper.find('[data-testid="pool-grant-feedback"]').exists()).toBe(true)
    })

    // 3. Switch pool ID -> stale state & feedback cleared, new pool data loaded
    await router.push('/traffic/pools/pool_usw2_nano')
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="pool-grant-feedback"]').exists()).toBe(false)
      expect(wrapper.findAll('h1')).toHaveLength(1)
    expect(wrapper.find('[data-testid="regional-allowance-indicator"]').text()).toContain(
        '100% 全额区域',
      )
      expect(wrapper.find('[data-testid="pool-ledger-events-card"]').text()).toContain(
        '俄勒冈全额池事件',
      )
      expect(wrapper.find('[data-testid="pool-ledger-events-card"]').text()).not.toContain(
        '删除旧实例，保留当月已用流量不清零',
      )
    })
  })

  it('TrafficOverviewView counts cleaning_up_dependents as an active countdown and excludes terminal states (D-04b)', async () => {
    setAuthenticatedUser(adminUser)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/overview') return sampleOverview as never
      if (path === '/api/v1/instances') return { items: sampleInstances, pagination: {} } as never
      if (path === '/api/v1/traffic/me/summary') return sampleUserSummary as never
      if (path === '/api/v1/traffic/breaker-locks') return { items: [], pagination: {} } as never
      if (path === '/api/v1/destruction-countdowns') {
        return {
          items: [
            { ...sampleCountdowns[0]!, id: 'cd_waiting', status: 'countdown_waiting' },
            { ...sampleCountdowns[0]!, id: 'cd_cleanup', status: 'cleaning_up_dependents' },
            { ...sampleCountdowns[1]!, id: 'cd_done', status: 'completed' },
            { ...sampleCountdowns[1]!, id: 'cd_cancel', status: 'cancelled' },
          ],
          pagination: {},
        } as never
      }
      if (path === '/api/v1/traffic/pools') return { items: samplePools, pagination: {} } as never
      if (path === '/api/v1/users') return { items: [adminUser, memberUser], pagination: {} } as never
      if (path === '/api/v1/traffic/instances/{id}') return sampleInstanceTrafficSummary as never
      if (path === '/api/v1/traffic/instances/{id}/buckets') {
        return { items: sampleTrafficBuckets, pagination: {} } as never
      }
      return {} as never
    })

    const router = makeTestRouter('/traffic')
    await router.isReady()

    const wrapper = trackMount(mount(TrafficOverviewView, { global: { plugins: [router] } }))
    await flushPromises()

    expect(wrapper.find('[data-testid="summary-countdowns-card"] .cp-metric-value').text()).toBe('2')
  })
})
