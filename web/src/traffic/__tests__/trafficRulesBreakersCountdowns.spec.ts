import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import TrafficRulesView from '../views/TrafficRulesView.vue'
import TrafficBreakersView from '../views/TrafficBreakersView.vue'
import TrafficCountdownsView from '../views/TrafficCountdownsView.vue'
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

  it('TrafficRulesView validates ascending tiers, detects stop-then-destroy trap, blocks auto_destroy without channel, and acquires confirmation token', async () => {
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

    expect(
      (noChanWrapper.find('[data-testid="auto-destroy-checkbox"]').element as HTMLInputElement)
        .disabled,
    ).toBe(true)
    expect(noChanWrapper.text()).toContain('未检测到可用的紧急通知渠道')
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

  it('TrafficBreakersView renders 6 states, checks reconciliation safety, and unlocks/controlled-starts with X-Confirmation-Token', async () => {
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

    const options = wrapper.findAll('[data-testid="breaker-status-filter"] option')
    expect(options.length).toBe(7)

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
    })
    await flushPromises()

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
    })
    await flushPromises()
    expect(wrapper.find('[data-testid="breaker-action-feedback"]').text()).toContain('job_cs_1')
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

  it('TrafficCountdownsView displays 12 states, maintenance locks, and supports cancel & extend with X-Confirmation-Token', async () => {
    setAuthenticatedUser(memberUser)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/destruction-countdowns') {
        return { items: sampleCountdowns, pagination: {} } as never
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
        return { ...sampleCountdowns[0], status: 'cancelled', version: 4 } as never
      }
      return {} as never
    })

    const router = makeTestRouter('/traffic/countdowns')
    await router.isReady()
    const wrapper = trackMount(mount(TrafficCountdownsView, { global: { plugins: [router] } }))
    await flushPromises()

    expect(wrapper.findAll('[data-testid="countdown-state-filter"] option').length).toBe(13)
    expect(wrapper.find('[data-testid="maintenance-lock-badge-cd_wait_1"]').exists()).toBe(true)
    expect(
      (wrapper.find('[data-testid="force-destroy-btn-cd_wait_1"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(
      (wrapper.find('[data-testid="cancel-countdown-btn-cd_commit_2"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)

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
    })
    await flushPromises()

    await wrapper.find('[data-testid="cancel-countdown-btn-cd_wait_1"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        '/api/v1/destruction-countdowns/{id}/cancel',
        expect.objectContaining({
          params: { path: { id: 'cd_wait_1' } },
          confirmationToken: 'ctok_cd_1',
        }),
      )
    })
  })
})
