import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import { formatMoney, formatMoneyCompact, moneyToDecimalString } from '../helpers'
import CostOverviewView from '../views/CostOverviewView.vue'
import ConsoleSubnav from '../components/ConsoleSubnav.vue'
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
    const listResp = {
      items: sampleBudgets,
      pagination: { limit: 50, has_more: false, next_cursor: null, sort_by: 'name', sort_dir: 'asc' },
    }

    // 1. super_admin creates global budget; aws_budgets item stays read-only
    setAuthenticatedUser(adminUser)
    const router = makeTestRouter('/cost/budgets')
    await router.isReady()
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
    // Member & readonly must hit guard and make zero API calls
    setAuthenticatedUser(memberUser)
    const router = makeTestRouter('/logs/cloud-api')
    await router.isReady()

    const getSpy = vi.spyOn(apiClient, 'get')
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

  it('ConsoleSubnav supports ArrowRight, ArrowLeft, Home, and End keyboard navigation', async () => {
    setAuthenticatedUser(memberUser)
    const router = makeTestRouter('/cost')
    await router.isReady()

    const wrapper = mount(ConsoleSubnav, {
      attachTo: document.body,
      props: {
        ariaLabel: '费用中心导航',
        tabs: [
          { label: '成本总览', to: '/cost' },
          { label: 'AWS Credits', to: '/cost/credits' },
          { label: '预算与告警', to: '/cost/budgets' },
        ],
      },
      global: { plugins: [router] },
    })

    const links = wrapper.findAll('a.cp-tab-underline').map((w) => w.element as HTMLAnchorElement)
    expect(links).toHaveLength(3)

    links[0]!.focus()
    expect(document.activeElement).toBe(links[0])

    await wrapper.find('nav').trigger('keydown', { key: 'ArrowRight' })
    expect(document.activeElement).toBe(links[1])

    await wrapper.find('nav').trigger('keydown', { key: 'End' })
    expect(document.activeElement).toBe(links[2])

    await wrapper.find('nav').trigger('keydown', { key: 'ArrowRight' })
    expect(document.activeElement).toBe(links[0])

    await wrapper.find('nav').trigger('keydown', { key: 'ArrowLeft' })
    expect(document.activeElement).toBe(links[2])

    await wrapper.find('nav').trigger('keydown', { key: 'Home' })
    expect(document.activeElement).toBe(links[0])

    wrapper.unmount()
  })

  it('formatMoney & formatMoneyCompact preserve small non-zero precision according to scale (N-05)', () => {
    expect(formatMoney({ amount_minor: 25_500_000, scale: 6, currency: 'USD' })).toBe('USD 25.50')
    expect(formatMoney({ amount_minor: 0, scale: 6, currency: 'USD' })).toBe('USD 0.00')
    expect(formatMoney({ amount_minor: 5_000, scale: 6, currency: 'USD' })).toBe('USD 0.005')
    expect(formatMoney({ amount_minor: 12, scale: 6, currency: 'USD' })).toBe('USD 0.000012')
    expect(formatMoney({ amount_minor: 1, scale: 6, currency: 'USD' })).toBe('USD 0.000001')
    expect(formatMoneyCompact({ amount_minor: 1, scale: 6, currency: 'USD' })).toBe('$0.000001')
    expect(formatMoneyCompact({ amount_minor: 5_000, scale: 6, currency: 'EUR' })).toBe('€0.005')
    expect(moneyToDecimalString({ amount_minor: 5_000, scale: 6, currency: 'USD' })).toBe('0.005')
  })

  it('CostOverviewView separates multi-currency daily_trend by selected currency (N-01)', async () => {
    setAuthenticatedUser(adminUser)
    const router = makeTestRouter('/cost')
    await router.isReady()

    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      ...sampleOverviewResponse.cost_summary,
      currency_summaries: [
        ...sampleOverviewResponse.cost_summary.currency_summaries,
        {
          currency: 'EUR',
          current_month_spend: { amount_minor: 15_000_000, scale: 6, currency: 'EUR' },
          last_month_spend: { amount_minor: 12_000_000, scale: 6, currency: 'EUR' },
          lightsail_spend: { amount_minor: 10_000_000, scale: 6, currency: 'EUR' },
          forecast_spend: { amount_minor: 18_000_000, scale: 6, currency: 'EUR' },
          scope_note: 'EUR 账单',
        },
      ],
      daily_trend: [
        { date: '2026-12-30', amount: { amount_minor: 5_000, scale: 6, currency: 'USD' } },
        { date: '2026-12-30', amount: { amount_minor: 8_800_000, scale: 6, currency: 'EUR' } },
      ],
    } as never)

    const wrapper = mount(CostOverviewView, { global: { plugins: [router] } })
    await flushPromises()

    expect(wrapper.find('[data-testid="cost-trend-currency-USD"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="cost-trend-currency-EUR"]').exists()).toBe(true)
    expect(wrapper.find('tbody').text()).toContain('USD 0.005')
    expect(wrapper.find('tbody').text()).not.toContain('EUR 8.80')

    await wrapper.find('[data-testid="cost-trend-currency-EUR"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('tbody').text()).toContain('EUR 8.80')
    expect(wrapper.find('tbody').text()).not.toContain('USD 0.005')
    wrapper.unmount()
  })

  it('CostBudgetsView shows explicit validation error UI for blank name or <= 0 limit (N-06)', async () => {
    setAuthenticatedUser(adminUser)
    const router = makeTestRouter('/cost/budgets')
    await router.isReady()
    vi.spyOn(apiClient, 'get').mockResolvedValue({
      items: sampleBudgets,
      pagination: { limit: 50, has_more: false, next_cursor: null, sort_by: 'name', sort_dir: 'asc' },
    } as never)
    const postSpy = vi.spyOn(apiClient, 'post')

    const wrapper = mount(CostBudgetsView, { global: { plugins: [router] } })
    await flushPromises()

    await wrapper.find('[data-testid="budget-create-btn"]').trigger('click')
    // Blank name -> shows validation error
    await wrapper.find('[data-testid="budget-name-input"]').setValue('   ')
    await wrapper.find('[data-testid="budget-amount-input"]').setValue('20')
    await wrapper.find('[data-testid="budget-form-card"] form').trigger('submit')
    await flushPromises()
    expect(wrapper.find('[data-testid="budget-validation-error"]').text()).toContain('预算名称')
    expect(postSpy).not.toHaveBeenCalled()

    // Zero amount -> rejected with validation error
    await wrapper.find('[data-testid="budget-name-input"]').setValue('Zero Cap')
    await wrapper.find('[data-testid="budget-amount-input"]').setValue('0')
    await wrapper.find('[data-testid="budget-form-card"] form').trigger('submit')
    await flushPromises()
    expect(wrapper.find('[data-testid="budget-validation-error"]').text()).toContain('大于 0')
    expect(postSpy).not.toHaveBeenCalled()
    wrapper.unmount()
  })

  it('Log views persist filters in route query, keep pagination visible on 0 local matches with 本页筛选 badge, and expand mobile details (N-07, N-08, N-09)', async () => {
    setAuthenticatedUser(adminUser)
    const auditRouter = makeTestRouter('/logs/audit?action=instance.reboot')
    await auditRouter.isReady()

    const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValue({
      items: [
        {
          id: 'aud_page1',
          occurred_at: '2026-12-31T12:00:00Z',
          actor_user_id: 'usr_admin_1',
          beneficiary_user_id: 'usr_admin_1',
          auth_identity: 'session',
          source_ip: '198.51.100.10',
          entrypoint: 'ui',
          account_id: 'acc_1',
          region: 'ap-northeast-1',
          resource_type: 'instance',
          resource_id: 'inst_1',
          resource_generation: 2,
          action: 'instance.reboot',
          policy_id: null,
          threshold_evidence: { ratio: 0.9 },
          before_state: null,
          after_state: null,
          request_id: 'req_aud_p1',
          aws_request_id: null,
          attempts: 1,
          duration_ms: 21,
          result: 'succeeded',
        },
      ],
      pagination: { limit: 50, has_more: true, next_cursor: 'cur_p2', sort_by: 'occurred_at', sort_dir: 'desc' },
    } as never)

    const auditWrapper = mount(AuditLogsView, { global: { plugins: [auditRouter] } })
    await flushPromises()
    // Restored initial action filter from URL query
    expect(getSpy).toHaveBeenCalledWith('/api/v1/logs/audit', {
      params: { query: expect.objectContaining({ action: 'instance.reboot' }) },
    })

    // Mobile expand works
    await auditWrapper.find('[data-testid="audit-mobile-expand-aud_page1"]').trigger('click')
    expect(auditWrapper.find('.cp-mobile-cards').text()).toContain('req_aud_p1')

    // Local actor filter yielding 0 matches keeps pagination visible + shows 本页筛选 badge
    await auditWrapper.find('[data-testid="audit-filter-actor"]').setValue('nonexistent_actor')
    await flushPromises()
    expect(auditWrapper.find('[data-testid="audit-local-filter-badge"]').text()).toContain('本页筛选')
    expect(auditWrapper.find('[data-testid="audit-next-btn"]').exists()).toBe(true)
    expect((auditWrapper.find('[data-testid="audit-next-btn"]').element as HTMLButtonElement).disabled).toBe(false)
    auditWrapper.unmount()

    // LoginLogsView: local method filter yielding 0 matches keeps pagination visible + mobile shows user_agent & user_id
    const loginRouter = makeTestRouter('/logs/logins')
    await loginRouter.isReady()
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      items: [
        {
          id: 'log_m1',
          occurred_at: '2026-12-31T11:00:00Z',
          user_id: 'usr_admin_1',
          identifier: 'rootadmin',
          method: 'password',
          source_ip: '203.0.113.20',
          user_agent: 'CustomAgent/2.0',
          result: 'succeeded',
        },
      ],
      pagination: { limit: 50, has_more: true, next_cursor: 'cur_login_2', sort_by: 'occurred_at', sort_dir: 'desc' },
    } as never)
    const loginWrapper = mount(LoginLogsView, { global: { plugins: [loginRouter] } })
    await flushPromises()
    expect(loginWrapper.find('[data-testid="login-mobile-card-log_m1"]').text()).toContain('CustomAgent/2.0')
    expect(loginWrapper.find('[data-testid="login-mobile-card-log_m1"]').text()).toContain('usr_admin_1')

    await loginWrapper.find('[data-testid="login-filter-method"]').setValue('passkey')
    await flushPromises()
    expect(loginWrapper.find('[data-testid="login-local-filter-badge"]').text()).toContain('本页筛选')
    expect(loginWrapper.find('[data-testid="login-next-btn"]').exists()).toBe(true)
    expect((loginWrapper.find('[data-testid="login-next-btn"]').element as HTMLButtonElement).disabled).toBe(false)
    loginWrapper.unmount()

    // CloudApiLogsView: mobile card includes occurred_at, error_code, and expand
    const capiRouter = makeTestRouter('/logs/cloud-api')
    await capiRouter.isReady()
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      items: [
        {
          id: 'capi_m1',
          occurred_at: '2026-12-31T12:00:00Z',
          account_id: 'acc_1',
          region: 'ap-northeast-1',
          service: 'lightsail',
          operation: 'GetInstances',
          aws_request_id: 'aws_req_m1',
          job_id: null,
          status_code: 429,
          throttled: true,
          duration_ms: 250,
          error_code: 'ThrottlingException',
        },
      ],
      pagination: { limit: 50, has_more: false, next_cursor: null, sort_by: 'occurred_at', sort_dir: 'desc' },
    } as never)
    const capiWrapper = mount(CloudApiLogsView, { global: { plugins: [capiRouter] } })
    await flushPromises()
    const capiMobile = capiWrapper.find('[data-testid="capi-mobile-card-capi_m1"]')
    expect(capiMobile.text()).toContain('ThrottlingException')
    expect(capiMobile.text()).toContain('2026')
    await capiWrapper.find('[data-testid="capi-mobile-expand-capi_m1"]').trigger('click')
    expect(capiMobile.text()).toContain('aws_req_m1')
    capiWrapper.unmount()
  })
})
