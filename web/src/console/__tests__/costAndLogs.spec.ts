import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import CostOverviewView from '../views/CostOverviewView.vue'
import CostCreditsView from '../views/CostCreditsView.vue'
import CostBudgetsView from '../views/CostBudgetsView.vue'
import AuditLogsView from '../views/AuditLogsView.vue'
import CloudApiLogsView from '../views/CloudApiLogsView.vue'
import LoginLogsView from '../views/LoginLogsView.vue'
import SystemLogsView from '../views/SystemLogsView.vue'
import { adminUser, memberUser, readonlyUser, sampleBudgets, sampleOverviewResponse } from './fixtures'

vi.mock('@/charts/echarts', () => ({
  loadECharts: vi.fn(async () => ({
    init: vi.fn(() => ({
      setOption: vi.fn(),
      resize: vi.fn(),
      dispose: vi.fn(),
    })),
  })),
}))

function makeTestRouter(initialPath = '/cost') {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  void router.push(initialPath)
  return router
}

describe('Cost & Log Views (Charts, Credits, Budgets CRUD, Cursor Pagination, Export, 3-Role Isolation)', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
  })

  it('CostOverviewView supports admin refresh, blocks member/readonly refresh, and never zero-fills missing data', async () => {
    setAuthenticatedUser(adminUser)
    const router = makeTestRouter('/cost')
    await router.isReady()

    vi.spyOn(apiClient, 'get').mockResolvedValue(sampleOverviewResponse.cost_summary as never)
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({
      job_id: 'job_cost_1',
      status: 'queued',
      status_url: '/api/v1/jobs/job_cost_1',
      message: '成本刷新任务已入队',
    } as never)

    const adminWrapper = mount(CostOverviewView, { global: { plugins: [router] } })
    await flushPromises()
    expect(adminWrapper.find('[data-testid="cost-account-input"]').exists()).toBe(true)
    expect(adminWrapper.find('[data-testid="cost-refresh-btn"]').exists()).toBe(true)

    await adminWrapper.find('[data-testid="cost-refresh-btn"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith('/api/v1/cost/refresh')
    adminWrapper.unmount()

    // Member/readonly view with permission_denied
    setAuthenticatedUser(readonlyUser)
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      period: 'current_month',
      availability: 'permission_denied',
      availability_note: '缺少 Cost Explorer 权限',
      currency_summaries: [],
      daily_trend: [],
      updated_at: null,
    } as never)
    const roWrapper = mount(CostOverviewView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roWrapper.find('[data-testid="cost-account-input"]').exists()).toBe(false)
    expect(roWrapper.find('[data-testid="cost-refresh-btn"]').exists()).toBe(false)
    expect(roWrapper.find('[data-testid="cost-availability-badge"]').text()).toContain('无账单查询权限')
    expect(roWrapper.find('[data-testid="cost-summary-empty"]').exists()).toBe(true)
    roWrapper.unmount()
  })

  it('CostCreditsView displays payer deduplication & expiry badges', async () => {
    setAuthenticatedUser(memberUser)
    const router = makeTestRouter('/cost/credits')
    await router.isReady()

    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      availability: 'available',
      availability_note: null,
      credits: [
        ...(sampleOverviewResponse.credits_summary?.credits ?? []),
        {
          id: 'cred_expired',
          source_payer_account_id: '444455556666',
          credit_name: 'Old Promotional Credit',
          remaining_amount: { amount_minor: 5_000_000, scale: 6, currency: 'USD' },
          applicable_products: ['AmazonLightsail'],
          expires_at: '2025-01-01T00:00:00Z',
          shared_status: 'account_only',
        },
      ],
      updated_at: '2026-12-31T12:00:00Z',
    } as never)

    const wrapper = mount(CostCreditsView, { global: { plugins: [router] } })
    await flushPromises()

    expect(wrapper.find('[data-testid="credit-row-cred_1"]').text()).toContain('即将到期')
    expect(wrapper.find('[data-testid="credit-row-cred_expired"]').text()).toContain('已过期')
    wrapper.unmount()
  })

  it('CostBudgetsView enforces 3-role permissions (admin all, member personal, readonly read-only)', async () => {
    const router = makeTestRouter('/cost/budgets')
    await router.isReady()

    const listResp = {
      items: sampleBudgets,
      pagination: { limit: 50, has_more: false, next_cursor: null, sort_by: 'name', sort_dir: 'asc' },
    }

    // 1. super_admin creates global budget; aws_budgets item stays read-only
    setAuthenticatedUser(adminUser)
    vi.spyOn(apiClient, 'get').mockResolvedValue(listResp as never)
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({
      ...sampleBudgets[1],
      id: 'bdg_new',
      name: 'Global Cap',
      scope_type: 'global',
      scope_id: null,
    } as never)

    const adminWrapper = mount(CostBudgetsView, { global: { plugins: [router] } })
    await flushPromises()
    expect(adminWrapper.find('[data-testid="budget-edit-bdg_global_1"]').exists()).toBe(false)
    expect(adminWrapper.find('[data-testid="budget-edit-bdg_user_1"]').exists()).toBe(true)

    await adminWrapper.find('[data-testid="budget-create-btn"]').trigger('click')
    expect(adminWrapper.find('[data-testid="budget-scope-select"]').text()).toContain('全局')
    await adminWrapper.find('[data-testid="budget-name-input"]').setValue('Global Cap')
    await adminWrapper.find('[data-testid="budget-amount-input"]').setValue('50')
    await adminWrapper.find('[data-testid="budget-form-card"] form').trigger('submit')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/cost/budgets',
      expect.objectContaining({
        body: expect.objectContaining({ name: 'Global Cap', scope_type: 'global' }),
      }),
    )
    adminWrapper.unmount()

    // 2. member scope selector is locked to 'user'
    setAuthenticatedUser(memberUser)
    const memberWrapper = mount(CostBudgetsView, { global: { plugins: [router] } })
    await flushPromises()
    await memberWrapper.find('[data-testid="budget-create-btn"]').trigger('click')
    const scopeSelect = memberWrapper.find('[data-testid="budget-scope-select"]').element as HTMLSelectElement
    expect(scopeSelect.disabled).toBe(true)
    expect(scopeSelect.value).toBe('user')
    memberWrapper.unmount()

    // 3. readonly cannot create/edit/delete
    setAuthenticatedUser(readonlyUser)
    const roWrapper = mount(CostBudgetsView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roWrapper.find('[data-testid="budget-create-btn"]').exists()).toBe(false)
    expect(roWrapper.find('[data-testid="budget-edit-bdg_user_1"]').exists()).toBe(false)
    expect(roWrapper.find('[data-testid="disabled-action-reason"]').text()).toContain('只读')
    roWrapper.unmount()
  })

  it('AuditLogsView & LoginLogsView support filtering, cursor pagination, and export download', async () => {
    setAuthenticatedUser(memberUser)
    const router = makeTestRouter('/logs/audit')
    await router.isReady()

    const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValue({
      items: [
        {
          id: 'aud_1',
          occurred_at: '2026-12-31T12:00:00Z',
          actor_user_id: 'usr_member_1',
          beneficiary_user_id: 'usr_member_1',
          auth_identity: 'session',
          source_ip: '198.51.100.10',
          entrypoint: 'ui',
          account_id: 'acc_1',
          region: 'ap-northeast-1',
          resource_type: 'instance',
          resource_id: 'inst_1',
          resource_generation: 2,
          action: 'instance.stop',
          policy_id: null,
          threshold_evidence: null,
          before_state: null,
          after_state: null,
          request_id: 'req_aud_1',
          aws_request_id: 'aws_req_1',
          attempts: 1,
          duration_ms: 42,
          result: 'succeeded',
        },
      ],
      pagination: {
        limit: 50,
        has_more: true,
        next_cursor: 'cur_2',
        sort_by: 'occurred_at',
        sort_dir: 'desc',
      },
    } as never)

    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({
      id: 'exp_1',
      log_kind: 'audit',
      format: 'csv',
      status: 'succeeded',
      download_url: '/api/v1/logs/exports/exp_1/download',
      created_at: '2026-12-31T12:05:00Z',
    } as never)

    const wrapper = mount(AuditLogsView, { global: { plugins: [router] } })
    await flushPromises()

    // Member does not see admin-only actor filter or admin log tabs
    expect(wrapper.find('[data-testid="audit-filter-actor"]').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('云 API 调用日志')

    await wrapper.find('[data-testid="audit-filter-action"]').setValue('instance.stop')
    await wrapper.find('form.cp-filter-bar').trigger('submit')
    await flushPromises()
    expect(getSpy).toHaveBeenLastCalledWith('/api/v1/logs/audit', {
      params: {
        query: expect.objectContaining({ action: 'instance.stop', sort_dir: 'desc' }),
      },
    })

    await wrapper.find('[data-testid="audit-next-btn"]').trigger('click')
    await flushPromises()
    expect(getSpy).toHaveBeenLastCalledWith('/api/v1/logs/audit', {
      params: {
        query: expect.objectContaining({ cursor: 'cur_2' }),
      },
    })

    await wrapper.find('[data-testid="audit-export-btn"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/logs/exports',
      expect.objectContaining({
        body: expect.objectContaining({ log_kind: 'audit', format: 'csv' }),
      }),
    )
    expect(wrapper.find('[data-testid="audit-export-download-link"]').attributes('href')).toBe(
      '/api/v1/logs/exports/exp_1/download',
    )
    wrapper.unmount()

    // LoginLogsView works cleanly for readonly
    setAuthenticatedUser(readonlyUser)
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      items: [
        {
          id: 'log_1',
          occurred_at: '2026-12-31T11:00:00Z',
          user_id: 'usr_readonly_1',
          identifier: 'bob_ro',
          method: 'password',
          source_ip: '203.0.113.20',
          user_agent: 'Mozilla/5.0',
          result: 'succeeded',
        },
      ],
      pagination: { limit: 50, has_more: false, next_cursor: null, sort_by: 'occurred_at', sort_dir: 'desc' },
    } as never)
    const loginWrapper = mount(LoginLogsView, { global: { plugins: [router] } })
    await flushPromises()
    expect(loginWrapper.find('[data-testid="login-row-log_1"]').text()).toContain('bob_ro')
    loginWrapper.unmount()
  })

  it('CloudApiLogsView and SystemLogsView enforce super_admin only and never leak API calls for non-admins', async () => {
    const router = makeTestRouter('/logs/cloud-api')
    await router.isReady()

    const getSpy = vi.spyOn(apiClient, 'get')

    // Member & readonly must hit guard and make zero API calls
    setAuthenticatedUser(memberUser)
    const mCapi = mount(CloudApiLogsView, { global: { plugins: [router] } })
    await flushPromises()
    expect(mCapi.find('[data-testid="admin-only-guard"]').exists()).toBe(true)
    expect(getSpy).not.toHaveBeenCalled()
    mCapi.unmount()

    setAuthenticatedUser(readonlyUser)
    const roSys = mount(SystemLogsView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roSys.find('[data-testid="admin-only-guard"]').exists()).toBe(true)
    expect(getSpy).not.toHaveBeenCalled()
    roSys.unmount()

    // super_admin loads both views cleanly
    setAuthenticatedUser(adminUser)
    getSpy.mockResolvedValueOnce({
      items: [
        {
          id: 'capi_1',
          occurred_at: '2026-12-31T12:00:00Z',
          account_id: 'acc_1',
          region: 'ap-northeast-1',
          service: 'lightsail',
          operation: 'GetInstances',
          aws_request_id: 'aws_123',
          job_id: null,
          status_code: 429,
          throttled: true,
          duration_ms: 310,
          error_code: 'ThrottlingException',
        },
      ],
      pagination: { limit: 50, has_more: false, next_cursor: null, sort_by: 'occurred_at', sort_dir: 'desc' },
    } as never)
    const aCapi = mount(CloudApiLogsView, { global: { plugins: [router] } })
    await flushPromises()
    expect(aCapi.find('[data-testid="capi-row-capi_1"]').text()).toContain('Throttled')
    aCapi.unmount()

    getSpy.mockResolvedValueOnce({
      items: [
        {
          id: 'sys_1',
          occurred_at: '2026-12-31T12:00:00Z',
          level: 'warn',
          component: 'cp_jobs::scheduler',
          message: 'Collector rate limit backoff applied',
          context: { backoff_ms: 1500 },
        },
      ],
      pagination: { limit: 50, has_more: false, next_cursor: null, sort_by: 'occurred_at', sort_dir: 'desc' },
    } as never)
    const aSys = mount(SystemLogsView, { global: { plugins: [router] } })
    await flushPromises()
    expect(aSys.find('[data-testid="syslog-row-sys_1"]').text()).toContain('cp_jobs::scheduler')
    aSys.unmount()
  })
})
