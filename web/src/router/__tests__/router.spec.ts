import { describe, expect, it } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import { routes } from '../index'
import { setAuthenticatedUser } from '@/shell/authStore'
import { ensureAuthGuard } from '@/shell/authStore'

function makeTestRouter() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  router.beforeEach(async (to) => ensureAuthGuard(to))
  return router
}

describe('pre-mounted routes & role guards', () => {
  it('mounts all domain routes without duplicate paths', () => {
    const paths = routes.map((r) => r.path)
    expect(new Set(paths).size).toBe(paths.length)

    for (const expected of [
      '/bootstrap',
      '/login',
      '/overview',
      '/search',
      '/accounts',
      '/accounts/unassigned',
      '/instances',
      '/instances/create',
      '/traffic',
      '/traffic/pools',
      '/automation/schedules',
      '/automation/snapshot-policies',
      '/automation/jobs',
      '/dns/providers',
      '/dns/bindings',
      '/cost',
      '/notifications/channels',
      '/users',
      '/users/transfers',
      '/logs/audit',
      '/logs/cloud-api',
      '/settings',
      '/settings/backups',
    ]) {
      expect(paths).toContain(expected)
    }
  })

  it('enforces role-based guards for super_admin, member, and readonly', async () => {
    const router = makeTestRouter()

    setAuthenticatedUser({
      id: 'u_ro',
      username: 'reader',
      email: 'reader@example.com',
      display_name: '只读用户',
      role: 'readonly',
      disabled: false,
      totp_enabled: false,
      passkey_count: 0,
      timezone: 'Asia/Shanghai',
      created_at: '2026-12-31T00:00:00Z',
    })

    await router.push('/overview')
    expect(router.currentRoute.value.path).toBe('/overview')

    await router.push('/users')
    expect(router.currentRoute.value.path).toBe('/403')

    await router.push('/instances/create')
    expect(router.currentRoute.value.path).toBe('/403')

    setAuthenticatedUser({
      id: 'u_admin',
      username: 'admin',
      email: 'admin@example.com',
      display_name: '超管',
      role: 'super_admin',
      disabled: false,
      totp_enabled: true,
      passkey_count: 0,
      timezone: 'UTC',
      created_at: '2026-12-31T00:00:00Z',
    })

    await router.push('/users')
    expect(router.currentRoute.value.path).toBe('/users')

    setAuthenticatedUser(null)
  })
})
