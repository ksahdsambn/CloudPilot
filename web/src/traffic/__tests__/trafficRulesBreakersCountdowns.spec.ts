import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { ApiError, apiClient } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import TrafficRulesView from '../views/TrafficRulesView.vue'
import TrafficBreakersView from '../views/TrafficBreakersView.vue'
import TrafficCountdownsView from '../views/TrafficCountdownsView.vue'
import {
  BREAKER_STATUS_META,
  DESTRUCTION_STATE_META,
  type BreakerLockStatus,
  type DestructionState,
} from '../helpers'
import {
  adminUser,
  memberUser,
  readonlyUser,
  sampleBreakers,
  sampleChannels,
  sampleCountdowns,
  sampleInstanceTrafficSummary,
  sampleInstances,
  sampleMaintenanceLocks,
  samplePools,
  sampleReconciliationClear,
  sampleRules,
} from './fixtures'

function makeTestRouter(initialPath: string) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  void router.push(initialPath)
  return router
}

describe('Traffic Rules, Breakers & Countdowns Views', () => {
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
    vi.useRealTimers()
  })

  it('TrafficRulesView renders Object->Condition->Action flow, validates ascending tiers, detects trap, blocks missing emergency channel with link, and acquires token', async () => {
    setAuthenticatedUser(memberUser)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/traffic/rules') return { items: sampleRules, pagination: {} } as never
      if (path === '/api/v1/instances') return { items: sampleInstances, pagination: {} } as never
      if (path === '/api/v1/notifications/channels') return { items: [], pagination: {} } as never
      return {} as never
    })

    const router = makeTestRouter('/traffic/rules')
    await router.isReady()

    const noChanWrapper = trackMount(mount(TrafficRulesView, { global: { plugins: [router] } }))
    await flushPromises()

    expect(noChanWrapper.find('[data-testid="page-header"]').exists()).toBe(true)
    expect(noChanWrapper.findAll('h1')).toHaveLength(1)
    expect(noChanWrapper.find('[data-testid="rule-flow-rule_inst_1"]').text()).toContain('对象')
    expect(noChanWrapper.find('[data-testid="rule-flow-rule_inst_1"]').text()).toContain('条件')
    expect(noChanWrapper.find('[data-testid="rule-flow-rule_inst_1"]').text()).toContain('动作')
    expect(
      (noChanWrapper.find('[data-testid="auto-destroy-checkbox"]').element as HTMLInputElement)
        .disabled,
    ).toBe(true)
    expect(noChanWrapper.find('[data-testid="missing-emergency-channel-alert"]').exists()).toBe(true)
    expect(
      noChanWrapper.find('[data-testid="goto-channels-link"]').attributes('href'),
    ).toBe('/notifications/channels')
    expect(
      noChanWrapper.find('[data-testid="disabled-action-link"]').attributes('href'),
    ).toBe('/notifications/channels')
    noChanWrapper.unmount()

    vi.restoreAllMocks()
    setAuthenticatedUser(adminUser)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/traffic/rules') return { items: sampleRules, pagination: {} } as never
      if (path === '/api/v1/instances') return { items: sampleInstances, pagination: {} } as never
      if (path === '/api/v1/notifications/channels') {
        return { items: sampleChannels, pagination: {} } as never
      }
      if (path === '/api/v1/traffic/pools') return { items: samplePools, pagination: {} } as never
      if (path === '/api/v1/users') return { items: [adminUser, memberUser], pagination: {} } as never
      return {} as never
    })
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ctok_rule_ad_1', expires_at: '2026-12-31T20:00:00Z' } as never
      }
      if (path === '/api/v1/traffic/rules') {
        return { ...sampleRules[0], id: 'rule_new_1', auto_destroy_enabled: true } as never
      }
      return {} as never
    })

    const wrapper = trackMount(mount(TrafficRulesView, { global: { plugins: [router] } }))
    await flushPromises()

    await wrapper.find('[data-testid="apply-template-btn"]').trigger('click')
    expect(wrapper.find('[data-testid="tier-row-3"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="rule-flow-preview"]').text()).toContain('→')

    await wrapper.find('[data-testid="tier-percent-input-1"]').setValue('60')
    await wrapper.find('form').trigger('submit.prevent')
    await flushPromises()
    expect(wrapper.find('[data-testid="rule-validation-errors"]').exists()).toBe(true)

    await wrapper.find('[data-testid="tier-percent-input-1"]').setValue('80')
    await wrapper.find('[data-testid="tier-action-select-2"]').setValue('stop')
    await wrapper.find('[data-testid="tier-action-select-3"]').setValue('destroy_notify')
    expect(wrapper.find('[data-testid="stop-then-destroy-trap-warning"]').exists()).toBe(true)

    await wrapper.find('[data-testid="auto-destroy-checkbox"]').setValue(true)
    await wrapper.find('form').trigger('submit.prevent')
    await flushPromises()

    await wrapper.find('[data-testid="confirm-phrase-input"]').setValue('确认启用自动销毁')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith('/api/v1/auth/confirmations', expect.anything())
      expect(postSpy).toHaveBeenCalledWith(
        '/api/v1/traffic/rules',
        expect.objectContaining({
          confirmationToken: 'ctok_rule_ad_1',
          body: expect.objectContaining({ auto_destroy_enabled: true }),
        }),
      )
      expect(wrapper.find('[data-testid="rules-action-feedback"]').exists()).toBe(true)
    })
  })

  it('TrafficRulesView caps readonly role with DisabledActionHint', async () => {
    setAuthenticatedUser(readonlyUser)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/traffic/rules') return { items: sampleRules, pagination: {} } as never
      if (path === '/api/v1/instances') return { items: sampleInstances, pagination: {} } as never
      if (path === '/api/v1/notifications/channels') {
        return { items: sampleChannels, pagination: {} } as never
      }
      return {} as never
    })

    const router = makeTestRouter('/traffic/rules')
    await router.isReady()
    const wrapper = trackMount(mount(TrafficRulesView, { global: { plugins: [router] } }))
    await flushPromises()

    expect((wrapper.find('[data-testid="save-rule-btn"]').element as HTMLButtonElement).disabled).toBe(
      true,
    )
    expect(wrapper.text()).toContain('readonly')
  })

  it('TrafficBreakersView renders all 6 states clearly badged, enforces admin-only controlled-start, and acquires X-Confirmation-Token', async () => {
    const allSixStatuses: BreakerLockStatus[] = [
      'clear',
      'active',
      're_stopping',
      'controlled_start_pending',
      'controlled_start_monitoring',
      'released',
    ]

    setAuthenticatedUser(adminUser)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/traffic/breaker-locks') {
        return { items: sampleBreakers, pagination: {} } as never
      }
      if (path === '/api/v1/instances') return { items: sampleInstances, pagination: {} } as never
      if (path === '/api/v1/system/reconciliation') return sampleReconciliationClear as never
      if (path === '/api/v1/traffic/instances/{id}') return sampleInstanceTrafficSummary as never
      return {} as never
    })
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ctok_brk_1', expires_at: '2026-12-31T20:00:00Z' } as never
      }
      if (path === '/api/v1/traffic/breaker-locks/{id}/release') {
        return { ...sampleBreakers[0], status: 'released' } as never
      }
      if (path === '/api/v1/traffic/breaker-locks/{id}/controlled-start') {
        return {
          job_id: 'job_cs_1',
          status: 'queued',
          status_url: '/api/v1/jobs/job_cs_1',
        } as never
      }
      return {} as never
    })

    const router = makeTestRouter('/traffic/breakers')
    await router.isReady()
    const wrapper = trackMount(mount(TrafficBreakersView, { global: { plugins: [router] } }))
    await flushPromises()

    expect(wrapper.find('[data-testid="page-header"]').exists()).toBe(true)
    expect(wrapper.findAll('h1')).toHaveLength(1)
    const options = wrapper.findAll('[data-testid="breaker-status-filter"] option')
    expect(options.length).toBe(7)
    for (const status of allSixStatuses) {
      expect(wrapper.find(`[data-testid="breaker-legend-${status}"]`).text()).toContain(
        BREAKER_STATUS_META[status].label,
      )
    }

    await wrapper.find('[data-testid="inspect-safety-btn-brk_1"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="safety-result-brk_1"]').exists()).toBe(true)

    await wrapper.find('[data-testid="release-breaker-btn-brk_1"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        '/api/v1/traffic/breaker-locks/{id}/release',
        expect.objectContaining({
          params: { path: { id: 'brk_1' } },
          confirmationToken: 'ctok_brk_1',
        }),
      )
      expect(wrapper.find('[data-testid="breaker-action-feedback"]').exists()).toBe(true)
    })

    await wrapper.find('[data-testid="controlled-start-btn-brk_1"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        '/api/v1/traffic/breaker-locks/{id}/controlled-start',
        expect.objectContaining({
          params: { path: { id: 'brk_1' } },
          confirmationToken: 'ctok_brk_1',
        }),
      )
      expect(wrapper.find('[data-testid="breaker-action-feedback"]').text()).toContain('job_cs_1')
    })
    wrapper.unmount()

    // Non-admin member cannot issue controlled-start
    setAuthenticatedUser(memberUser)
    const memberWrapper = trackMount(mount(TrafficBreakersView, { global: { plugins: [router] } }))
    await flushPromises()
    expect(
      (memberWrapper.find('[data-testid="controlled-start-btn-brk_1"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(memberWrapper.text()).toContain('仅超级管理员可签发')
  })

  it('TrafficBreakersView enforces readonly DisabledActionHint and blocks actions during reconciliation freeze', async () => {
    setAuthenticatedUser(readonlyUser)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/traffic/breaker-locks') {
        return { items: sampleBreakers, pagination: {} } as never
      }
      if (path === '/api/v1/instances') return { items: sampleInstances, pagination: {} } as never
      return {} as never
    })

    const router = makeTestRouter('/traffic/breakers')
    await router.isReady()
    const roWrapper = trackMount(mount(TrafficBreakersView, { global: { plugins: [router] } }))
    await flushPromises()

    expect(
      (roWrapper.find('[data-testid="release-breaker-btn-brk_1"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(roWrapper.find('[data-testid="disabled-action-reason"]').text()).toContain('readonly')
    roWrapper.unmount()

    vi.restoreAllMocks()
    setAuthenticatedUser(adminUser)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/traffic/breaker-locks') {
        return { items: sampleBreakers, pagination: {} } as never
      }
      if (path === '/api/v1/instances') return { items: sampleInstances, pagination: {} } as never
      if (path === '/api/v1/system/reconciliation') {
        return {
          ...sampleReconciliationClear,
          mutations_paused: true,
          pause_reason: '恢复后待对账',
        } as never
      }
      return {} as never
    })

    const frozenWrapper = trackMount(mount(TrafficBreakersView, { global: { plugins: [router] } }))
    await flushPromises()
    expect(frozenWrapper.find('[data-testid="reconciliation-freeze-banner"]').exists()).toBe(true)
    expect(
      (frozenWrapper.find('[data-testid="release-breaker-btn-brk_1"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
  })

  it('TrafficCountdownsView displays all 12 states, UTC/local deadlines, cancel/extend/destroy with token, and handles 409 version/generation conflict', async () => {
    const allTwelveStates: DestructionState[] = [
      'pending_pre_notice',
      'countdown_waiting',
      'pre_commit_verifying',
      'snapshotting_prereq',
      'committing',
      'deleting_cloud',
      'cleaning_up_dependents',
      'completed',
      'cancelled',
      'snapshot_failed_aborted',
      'waiting_manual_verification',
      'unknown_outcome_reconciling',
    ]

    let currentCountdowns = [...sampleCountdowns]
    setAuthenticatedUser(adminUser)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/destruction-countdowns') {
        return { items: currentCountdowns, pagination: {} } as never
      }
      if (path === '/api/v1/instances') return { items: sampleInstances, pagination: {} } as never
      if (path === '/api/v1/maintenance-locks') {
        return { items: sampleMaintenanceLocks, pagination: {} } as never
      }
      return {} as never
    })

    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ctok_cd_1', expires_at: '2026-12-31T20:00:00Z' } as never
      }
      if (path === '/api/v1/destruction-countdowns/{id}/extend') {
        return {
          ...sampleCountdowns[0],
          version: 4,
          execute_after: new Date(Date.now() + 50 * 60 * 1000).toISOString(),
        } as never
      }
      if (path === '/api/v1/destruction-countdowns/{id}/cancel') {
        // First cancel simulates concurrent 409 conflict & state transition to committing
        currentCountdowns = [
          { ...sampleCountdowns[0]!, status: 'committing', version: 4 },
          sampleCountdowns[1]!,
        ]
        throw new ApiError({
          status: 409,
          code: 'VERSION_CONFLICT',
          message: '倒计时已进入 committing，取消被服务端拒绝',
          requestId: 'req_cd_409',
          retryable: false,
        })
      }
      if (path === '/api/v1/instances/{id}/actions') {
        return {
          job_id: 'job_destroy_now_1',
          status: 'queued',
          status_url: '/api/v1/jobs/job_destroy_now_1',
        } as never
      }
      return {} as never
    })

    const router = makeTestRouter('/traffic/countdowns')
    await router.isReady()
    const wrapper = trackMount(mount(TrafficCountdownsView, { global: { plugins: [router] } }))
    await flushPromises()

    expect(wrapper.find('[data-testid="page-header"]').exists()).toBe(true)
    expect(wrapper.findAll('h1')).toHaveLength(1)
    expect(wrapper.findAll('[data-testid="countdown-state-filter"] option').length).toBe(13)
    for (const st of allTwelveStates) {
      expect(wrapper.find(`[data-testid="countdown-legend-${st}"]`).text()).toContain(
        DESTRUCTION_STATE_META[st].label,
      )
    }

    expect(wrapper.find('[data-testid="maintenance-lock-badge-cd_wait_1"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="countdown-deadline-utc-cd_wait_1"]').text()).toContain('UTC')
    expect(wrapper.find('[data-testid="countdown-deadline-local-cd_wait_1"]').text()).toContain('本地时间')
    expect(wrapper.find('[data-testid="countdown-row-cd_wait_1"]').text()).toContain('rcpt_tg_9901')
    expect(
      (wrapper.find('[data-testid="force-destroy-btn-cd_wait_1"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(
      (wrapper.find('[data-testid="cancel-countdown-btn-cd_commit_2"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)

    // Extend succeeds
    await wrapper.find('[data-testid="extend-countdown-btn-cd_wait_1"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        '/api/v1/destruction-countdowns/{id}/extend',
        expect.objectContaining({
          params: { path: { id: 'cd_wait_1' } },
          confirmationToken: 'ctok_cd_1',
          body: expect.objectContaining({ extend_minutes: 30, expected_version: 3 }),
        }),
      )
      expect(wrapper.find('[data-testid="countdown-action-feedback"]').exists()).toBe(true)
    })

    // Concurrent 409 conflict on cancel -> shows conflict notice and reloads latest state (committing)
    await wrapper.find('[data-testid="cancel-countdown-btn-cd_wait_1"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="countdown-conflict-notice"]').exists()).toBe(true)
      expect(wrapper.find('[data-testid="countdown-status-cd_wait_1"]').text()).toContain('committing')
    })
    expect(
      (wrapper.find('[data-testid="cancel-countdown-btn-cd_wait_1"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)

    // Immediate manual destroy via ConfirmDangerModal for an unlocked countdown
    currentCountdowns = [
      {
        id: 'cd_unlocked_3',
        instance_id: 'inst_unlocked_3',
        instance_generation: 5,
        trigger_path: 'pure_expiry',
        status: 'countdown_waiting',
        version: 1,
        notice_receipt_id: 'rcpt_tg_9903',
        notice_accepted_at: '2026-12-31T18:00:00Z',
        execute_after: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
        snapshot_before_destroy: false,
        created_at: '2026-12-31T18:00:00Z',
      },
    ]
    // Remount with unlocked countdown instance (no maintenance/protection lock)
    wrapper.unmount()
    vi.restoreAllMocks()
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/destruction-countdowns') {
        return { items: currentCountdowns, pagination: {} } as never
      }
      if (path === '/api/v1/instances') {
        return {
          items: [
            {
              ...sampleInstances[0]!,
              id: 'inst_unlocked_3',
              alias: '可立即销毁节点-03',
              generation: 5,
              protection_locked: false,
              auto_destroy_authorized: true,
              active_lock_types: [],
            },
          ],
          pagination: {},
        } as never
      }
      if (path === '/api/v1/maintenance-locks') return { items: [], pagination: {} } as never
      return {} as never
    })
    const destroyPostSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ctok_destroy_now', expires_at: '2026-12-31T20:00:00Z' } as never
      }
      if (path === '/api/v1/instances/{id}/actions') {
        return {
          job_id: 'job_destroy_now_1',
          status: 'queued',
          status_url: '/api/v1/jobs/job_destroy_now_1',
        } as never
      }
      return {} as never
    })

    const w2 = trackMount(mount(TrafficCountdownsView, { global: { plugins: [router] } }))
    await flushPromises()

    await w2.find('[data-testid="force-destroy-btn-cd_unlocked_3"]').trigger('click')
    await flushPromises()
    await w2.find('[data-testid="confirm-phrase-input"]').setValue('可立即销毁节点-03')
    await flushPromises()
    await w2.find('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(destroyPostSpy).toHaveBeenCalledWith(
        '/api/v1/instances/{id}/actions',
        expect.objectContaining({
          params: { path: { id: 'inst_unlocked_3' } },
          confirmationToken: 'ctok_destroy_now',
          body: expect.objectContaining({
            action: 'destroy',
            expected_generation: 5,
          }),
        }),
      )
      expect(w2.find('[data-testid="countdown-action-feedback"]').exists()).toBe(true)
    })
  })

  it('TrafficCountdownsView re-verifies countdowns on visibilitychange to visible and cleans up listener on unmount (D-04a)', async () => {
    setAuthenticatedUser(adminUser)
    const getSpy = vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/destruction-countdowns') {
        return { items: sampleCountdowns, pagination: {} } as never
      }
      if (path === '/api/v1/instances') return { items: sampleInstances, pagination: {} } as never
      if (path === '/api/v1/maintenance-locks') {
        return { items: sampleMaintenanceLocks, pagination: {} } as never
      }
      return {} as never
    })

    let currentVisibility: DocumentVisibilityState = 'visible'
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => currentVisibility,
    })

    const router = makeTestRouter('/traffic/countdowns')
    await router.isReady()
    const wrapper = trackMount(mount(TrafficCountdownsView, { global: { plugins: [router] } }))
    await flushPromises()

    const countCountdownGets = () =>
      getSpy.mock.calls.filter(([path]) => path === '/api/v1/destruction-countdowns').length

    expect(countCountdownGets()).toBe(1)

    // Hidden transition should NOT trigger reload
    currentVisibility = 'hidden'
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    expect(countCountdownGets()).toBe(1)

    // Returning to visible MUST re-verify countdowns with server
    currentVisibility = 'visible'
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    expect(countCountdownGets()).toBe(2)

    // After unmount, visibilitychange listener must be removed
    wrapper.unmount()
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    expect(countCountdownGets()).toBe(2)
  })
})
