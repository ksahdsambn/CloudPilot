import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import IpRotationView from '../views/IpRotationView.vue'
import LocksView from '../views/LocksView.vue'
import {
  MOCK_INSTANCES,
  MOCK_IP_ROTATION_POLICIES,
  MOCK_MAINTENANCE_LOCKS,
  MOCK_USERS,
} from './fixtures'

function makeTestRouter(initialPath: string) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  void router.push(initialPath)
  return router
}

describe('IpRotationView & LocksView', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
    document.body.innerHTML = ''
  })

  it('IpRotationView runs dynamic IPv4 preflight checks, blocks static/ipv6/breaker instances, and triggers manual rotate for eligible instances', async () => {
    const router = makeTestRouter('/automation/ip-rotation')
    await router.isReady()

    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/ip-rotation-policies') {
        return {
          items: MOCK_IP_ROTATION_POLICIES,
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

    // Readonly: cannot create or rotate
    setAuthenticatedUser(MOCK_USERS.readonly)
    const roWrapper = mount(IpRotationView, { global: { plugins: [router] } })
    await flushPromises()
    expect(
      (roWrapper.get('[data-testid="open-create-ip-rotation-btn"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(
      (roWrapper.get('[data-testid="rotate-now-inst_dyn_1"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    roWrapper.unmount()

    // Member: dynamic running inst_dyn_1 allowed; static inst_static_2 and ipv6/breaker inst_ipv6_3 blocked
    setAuthenticatedUser(MOCK_USERS.member)
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({
      job_id: 'job_rot_now',
      status: 'queued',
      status_url: '/api/v1/jobs/job_rot_now',
    } as never)

    const memWrapper = mount(IpRotationView, { global: { plugins: [router] } })
    await flushPromises()

    expect(
      (memWrapper.get('[data-testid="rotate-now-inst_dyn_1"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(false)
    expect(
      (memWrapper.get('[data-testid="rotate-now-inst_static_2"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(
      (memWrapper.get('[data-testid="rotate-now-inst_ipv6_3"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(memWrapper.get('[data-testid="preflight-row-inst_static_2"]').text()).toContain(
      '静态 IP',
    )
    expect(memWrapper.get('[data-testid="ip-type-badge-inst_static_2"]').text()).toContain(
      '静态 IPv4',
    )
    expect(memWrapper.get('[data-testid="ip-type-badge-inst_ipv6_3"]').text()).toContain(
      'ipv6-only',
    )
    expect(memWrapper.get('[data-testid="preflight-row-inst_ipv6_3"]').text()).toContain(
      '仅 IPv6',
    )
    expect(memWrapper.get('[data-testid="preflight-row-inst_ipv6_3"]').text()).toContain(
      '流量熔断锁',
    )

    await memWrapper.get('[data-testid="rotate-now-inst_dyn_1"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/instances/{id}/actions',
      expect.objectContaining({
        params: { path: { id: 'inst_dyn_1' } },
        body: expect.objectContaining({ action: 'rotate_ip' }),
      }),
    )
    memWrapper.unmount()
  })

  it('LocksView displays 5-tier priority matrix, enforces roles, and creates/releases maintenance locks', async () => {
    const router = makeTestRouter('/automation/locks')
    await router.isReady()

    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/maintenance-locks') {
        return {
          items: MOCK_MAINTENANCE_LOCKS,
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

    // Readonly blocked
    setAuthenticatedUser(MOCK_USERS.readonly)
    const roWrapper = mount(LocksView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roWrapper.get('[data-testid="lock-types-distinction"]').text()).toContain('维护锁')
    expect(roWrapper.get('[data-testid="lock-types-distinction"]').text()).toContain('人工停机锁')
    expect(roWrapper.get('[data-testid="lock-type-badge-lock_1"]').text()).toContain('维护锁')
    expect(roWrapper.get('[data-testid="lock-type-badge-lock_2"]').text()).toContain('人工停机锁')
    expect(roWrapper.get('[data-testid="lock-row-lock_1"]').text()).toContain('定时开机')
    expect(roWrapper.get('[data-testid="lock-priority-card"]').text()).toContain('第 1 级')
    expect(roWrapper.get('[data-testid="lock-priority-card"]').text()).toContain('第 5 级')
    expect(
      (roWrapper.get('[data-testid="open-create-lock-btn"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(
      (roWrapper.get('[data-testid="release-lock-lock_1"]').element as HTMLButtonElement).disabled,
    ).toBe(true)
    roWrapper.unmount()

    // Member cannot release admin-created lock_1 (release guard)
    setAuthenticatedUser(MOCK_USERS.member)
    const memWrapper = mount(LocksView, { global: { plugins: [router] } })
    await flushPromises()
    expect(
      (memWrapper.get('[data-testid="release-lock-lock_1"]').element as HTMLButtonElement).disabled,
    ).toBe(true)
    expect(memWrapper.get('[data-testid="lock-row-lock_1"]').text()).toContain('仅超级管理员或锁创建者可解除')
    memWrapper.unmount()

    // Super admin creates & releases lock
    setAuthenticatedUser(MOCK_USERS.super_admin)
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/maintenance-locks') {
        return {
          id: 'lock_new',
          instance_id: 'inst_dyn_1',
          lock_type: 'maintenance',
          reason: '磁盘维护',
          expires_at: null,
          active: true,
          created_at: '2026-12-31T12:00:00Z',
        } as never
      }
      if (path === '/api/v1/maintenance-locks/{id}/release') {
        return {
          ...MOCK_MAINTENANCE_LOCKS[0]!,
          active: false,
        } as never
      }
      return {} as never
    })

    const adminWrapper = mount(LocksView, {
      attachTo: document.body,
      global: { plugins: [router] },
    })
    await flushPromises()

    await adminWrapper.get('[data-testid="release-lock-lock_1"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/maintenance-locks/{id}/release',
      expect.objectContaining({ params: { path: { id: 'lock_1' } } }),
    )

    await adminWrapper.get('[data-testid="open-create-lock-btn"]').trigger('click')
    await adminWrapper.get('[data-testid="lock-reason-input"]').setValue('磁盘维护')
    await adminWrapper.get('[data-testid="lock-submit-btn"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/maintenance-locks',
      expect.objectContaining({
        body: expect.objectContaining({ lock_type: 'maintenance', reason: '磁盘维护' }),
      }),
    )
    adminWrapper.unmount()
  })
})
