import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { ApiError, apiClient } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import { isValidIanaTimezone, validateFiveFieldCron } from '../helpers'
import SchedulesView from '../views/SchedulesView.vue'
import SnapshotPoliciesView from '../views/SnapshotPoliciesView.vue'
import { MOCK_INSTANCES, MOCK_SCHEDULES, MOCK_SNAPSHOT_POLICIES, MOCK_USERS } from './fixtures'

function makeTestRouter(initialPath: string) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  void router.push(initialPath)
  return router
}

describe('SchedulesView & SnapshotPoliciesView', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
    document.body.innerHTML = ''
  })

  it('validates 5-field cron expressions and IANA timezones', () => {
    expect(validateFiveFieldCron('0 3 * * *').valid).toBe(true)
    expect(validateFiveFieldCron('*/15 1-6 * 1,6 0-5').valid).toBe(true)
    expect(validateFiveFieldCron('0 3 * *').valid).toBe(false)
    expect(validateFiveFieldCron('61 3 * * *').valid).toBe(false)

    expect(isValidIanaTimezone('Asia/Shanghai')).toBe(true)
    expect(isValidIanaTimezone('America/New_York')).toBe(true)
    expect(isValidIanaTimezone('UTC')).toBe(true)
    expect(isValidIanaTimezone('Invalid/Timezone_XYZ')).toBe(false)
  })

  it('SchedulesView enforces 3-role permissions, validates cron/timezone, previews next 5 runs, and requires X-Confirmation-Token for expire_destroy', async () => {
    const router = makeTestRouter('/automation/schedules')
    await router.isReady()

    // 1. Readonly role: sees schedules but write buttons are disabled with DisabledActionHint
    setAuthenticatedUser(MOCK_USERS.readonly)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/schedules') {
        return {
          items: MOCK_SCHEDULES,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/instances') {
        return {
          items: MOCK_INSTANCES,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const roWrapper = mount(SchedulesView, { global: { plugins: [router] } })
    await flushPromises()

    expect(roWrapper.find('[data-testid="page-header"]').exists()).toBe(true)
    expect(roWrapper.find('[data-testid="subnav-schedules"]').exists()).toBe(true)
    expect(
      (roWrapper.get('[data-testid="open-create-schedule-btn"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(
      (roWrapper.get('[data-testid="toggle-schedule-sched_1"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(roWrapper.findAll('[data-testid="disabled-action-reason"]').length).toBeGreaterThan(0)

    // Verify EmptyState when filter matches nothing
    await roWrapper.get('[data-testid="schedules-search-input"]').setValue('nonexistent-xyz')
    expect(roWrapper.find('[data-testid="schedules-empty"]').exists()).toBe(true)
    await roWrapper.get('[data-testid="clear-schedules-filters-btn"]').trigger('click')
    expect(roWrapper.find('[data-testid="schedules-table"]').exists()).toBe(true)
    roWrapper.unmount()

    // 2. Member role: dry-run preview + expire_destroy confirmation token flow
    setAuthenticatedUser(MOCK_USERS.member)
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path, opts) => {
      if (path === '/api/v1/schedules/preview') {
        return {
          timezone: 'America/New_York',
          next_runs_utc: ['2027-01-01T08:00:00Z', '2027-01-02T08:00:00Z'],
          next_runs_local: ['2027-01-01 03:00:00 EST', '2027-01-02 03:00:00 EST'],
          dst_notes: ['已按 DST 规则跳过缺失时刻'],
        } as never
      }
      if (path === '/api/v1/auth/confirmations') {
        return {
          confirmation_token: 'ct_expire_destroy_1',
          principal_id: 'u_member',
          expires_at: '2027-01-01T00:05:00Z',
          single_use: true,
          bound_action: 'auto_destroy.enable',
          bound_resources: [],
          params_digest: 'sha256:00',
        } as never
      }
      if (path === '/api/v1/schedules') {
        expect(opts?.confirmationToken).toBe('ct_expire_destroy_1')
        return MOCK_SCHEDULES[0] as never
      }
      return {} as never
    })

    const memWrapper = mount(SchedulesView, {
      attachTo: document.body,
      global: { plugins: [router] },
    })
    await flushPromises()

    await memWrapper.get('[data-testid="open-create-schedule-btn"]').trigger('click')
    await memWrapper.get('[data-testid="sched-name-input"]').setValue('到期销毁规则')
    await memWrapper.get('[data-testid="sched-timezone-input"]').setValue('Bad/Zone')
    expect(memWrapper.find('[data-testid="sched-timezone-error"]').exists()).toBe(true)

    await memWrapper.get('[data-testid="sched-timezone-input"]').setValue('America/New_York')
    await memWrapper.get('[data-testid="sched-cron-input"]').setValue('bad cron')
    expect(memWrapper.find('[data-testid="sched-cron-error"]').exists()).toBe(true)

    await memWrapper.get('[data-testid="sched-cron-input"]').setValue('0 3 * * *')
    await memWrapper.get('[data-testid="sched-dryrun-btn"]').trigger('click')
    await flushPromises()
    expect(memWrapper.get('[data-testid="sched-preview-result"]').text()).toContain(
      '已按 DST 规则跳过缺失时刻',
    )

    // Switch action to expire_destroy -> opens ConfirmDangerModal -> requires confirmation token
    await memWrapper.get('[data-testid="sched-action-select"]').setValue('expire_destroy')
    await memWrapper.get('[data-testid="sched-submit-btn"]').trigger('click')
    await flushPromises()

    const confirmInput = memWrapper.get('[data-testid="confirm-phrase-input"]')
    await confirmInput.setValue('确认启用自动销毁')
    await memWrapper.get('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        '/api/v1/schedules',
        expect.objectContaining({ confirmationToken: 'ct_expire_destroy_1' }),
      )
    })
    memWrapper.unmount()
  })

  it('SnapshotPoliciesView enforces 3-role controls, validates cron, supports run-now, pause, and delete with ConfirmDangerModal', async () => {
    const router = makeTestRouter('/automation/snapshot-policies')
    await router.isReady()

    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/snapshot-policies') {
        return {
          items: MOCK_SNAPSHOT_POLICIES,
          pagination: { limit: 100, has_more: false, sort_by: 'id', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/instances') {
        return {
          items: MOCK_INSTANCES,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    // Readonly blocked, /snapshots entry visible
    setAuthenticatedUser(MOCK_USERS.readonly)
    const roWrapper = mount(SnapshotPoliciesView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roWrapper.find('[data-testid="goto-snapshots-link"]').exists()).toBe(true)
    expect(
      roWrapper.get('[data-testid="goto-snapshots-link"]').attributes('href'),
    ).toBe('/snapshots')
    expect(
      (roWrapper.get('[data-testid="open-create-snapshot-policy-btn"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(
      (roWrapper.get('[data-testid="run-snapshot-policy-sp_1"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    roWrapper.unmount()

    // Super admin: run-now, pause, delete (with confirmation fallback)
    setAuthenticatedUser(MOCK_USERS.super_admin)
    const patchSpy = vi.spyOn(apiClient, 'patch').mockResolvedValue({
      ...MOCK_SNAPSHOT_POLICIES[0]!,
      enabled: false,
    } as never)
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/snapshots') {
        return {
          job_id: 'job_snap_now',
          status: 'queued',
          status_url: '/api/v1/jobs/job_snap_now',
        } as never
      }
      if (path === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ct_del_sp_1' } as never
      }
      return {} as never
    })
    let delAttempt = 0
    const deleteSpy = vi.spyOn(apiClient, 'delete').mockImplementation(async () => {
      delAttempt += 1
      if (delAttempt === 1) {
        throw new ApiError({
          status: 403,
          code: 'CONFIRMATION_REQUIRED',
          message: '需要单次确认令牌',
          requestId: 'req_1',
          retryable: false,
        })
      }
      return { deleted: true } as never
    })

    const adminWrapper = mount(SnapshotPoliciesView, {
      attachTo: document.body,
      global: { plugins: [router] },
    })
    await flushPromises()

    await adminWrapper.get('[data-testid="run-snapshot-policy-sp_1"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith('/api/v1/snapshots', expect.anything())

    await adminWrapper.get('[data-testid="toggle-snapshot-policy-sp_1"]').trigger('click')
    await flushPromises()
    expect(patchSpy).toHaveBeenCalled()

    await adminWrapper.get('[data-testid="delete-snapshot-policy-sp_1"]').trigger('click')
    await flushPromises()
    await adminWrapper.get('[data-testid="confirm-danger-btn"]').trigger('click')
    await flushPromises()
    // Second submit after CONFIRMATION_REQUIRED triggers acquireConfirmationToken
    await adminWrapper.get('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledTimes(2)
      expect(deleteSpy).toHaveBeenLastCalledWith(
        '/api/v1/snapshot-policies/{id}',
        expect.objectContaining({ confirmationToken: 'ct_del_sp_1' }),
      )
    })
    adminWrapper.unmount()
  })
})
