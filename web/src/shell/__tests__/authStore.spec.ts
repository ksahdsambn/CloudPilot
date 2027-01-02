import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, apiClient, type UserProfile } from '@/api/client'
import {
  closeReauthModal,
  ensureAuthGuard,
  isReauthenticated,
  openReauthModal,
  performReauth,
  reauthRemainingSeconds,
  refreshSession,
  resetAuthStoreForTest,
  setAuthenticatedUser,
  setSessionRevokedHandler,
  startEventStream,
  useAuthStore,
} from '../authStore'

const sampleUser: UserProfile = {
  id: 'u_alice',
  username: 'alice',
  email: 'alice@example.com',
  display_name: 'Alice',
  role: 'member',
  disabled: false,
  totp_enabled: true,
  passkey_count: 1,
  timezone: 'Asia/Shanghai',
  reauthenticated_until: null,
  created_at: '2026-12-31T00:00:00Z',
}

describe('authStore', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it('checks session refresh and route guard transitions', async () => {
    const getSpy = vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/bootstrap/status') {
        return { bootstrapped: true } as never
      }
      if (path === '/api/v1/auth/me') {
        return sampleUser as never
      }
      throw new Error(`unexpected GET ${String(path)}`)
    })

    await refreshSession()
    const auth = useAuthStore()
    expect(auth.isAuthenticated.value).toBe(true)
    expect(auth.state.user?.username).toBe('alice')
    expect(auth.state.dataUpdatedAt).not.toBeNull()
    expect(getSpy).toHaveBeenCalledTimes(2)

    const allowed = await ensureAuthGuard({
      path: '/instances',
      fullPath: '/instances',
      meta: { roles: ['super_admin', 'member'] },
    } as never)
    expect(allowed).toBe(true)

    const denied = await ensureAuthGuard({
      path: '/users',
      fullPath: '/users',
      meta: { roles: ['super_admin'] },
    } as never)
    expect(denied).toBe('/403')
  })

  it('tracks 5-minute reauthentication window and opens modal on request', async () => {
    const futureIso = new Date(Date.now() + 240_000).toISOString()
    setAuthenticatedUser({ ...sampleUser, reauthenticated_until: null })
    expect(isReauthenticated()).toBe(false)
    expect(reauthRemainingSeconds()).toBe(0)

    const postSpy = vi
      .spyOn(apiClient, 'post')
      .mockResolvedValueOnce({ reauthenticated_until: futureIso } as never)

    const auth = useAuthStore()
    const modalPromise = openReauthModal('解除实例销毁保护')
    expect(auth.state.reauthModalOpen).toBe(true)
    expect(auth.state.reauthActionLabel).toBe('解除实例销毁保护')

    const res = await performReauth({ method: 'password', password: 'secret-password' })
    expect(res.reauthenticated_until).toBe(futureIso)
    expect(postSpy).toHaveBeenCalledWith('/api/v1/auth/reauth', {
      body: { method: 'password', password: 'secret-password' },
    })
    expect(isReauthenticated()).toBe(true)
    expect(reauthRemainingSeconds()).toBeGreaterThan(200)

    closeReauthModal(true)
    expect(await modalPromise).toBe(true)
    expect(auth.state.reauthModalOpen).toBe(false)
  })

  it('handles session revocation from SSE event and API 401/SESSION_REVOKED', async () => {
    const listeners = new Map<string, (evt: MessageEvent) => void>()
    const mockSource = {
      onopen: null as (() => void) | null,
      onerror: null as (() => void) | null,
      addEventListener: vi.fn((type: string, cb: (evt: MessageEvent) => void) => {
        listeners.set(type, cb)
      }),
      close: vi.fn(),
    }
    vi.stubGlobal('EventSource', vi.fn(() => mockSource))

    const revokedCallback = vi.fn()
    setSessionRevokedHandler(revokedCallback)
    setAuthenticatedUser(sampleUser, 'csrf_abc')

    const auth = useAuthStore()
    startEventStream()
    mockSource.onopen?.()
    expect(auth.state.sseStatus).toBe('connected')

    const revokedHandler = listeners.get('session.revoked')
    expect(revokedHandler).toBeDefined()
    revokedHandler?.({
      data: JSON.stringify({
        event_id: 'evt_1',
        event_type: 'session.revoked',
        occurred_at: '2026-12-31T10:40:00Z',
        payload: {},
      }),
      lastEventId: 'evt_1',
    } as MessageEvent)

    expect(auth.isAuthenticated.value).toBe(false)
    expect(auth.state.sessionRevoked).toBe(true)
    expect(auth.state.sseStatus).toBe('closed')
    expect(apiClient.getCsrfToken()).toBeNull()
    expect(mockSource.close).toHaveBeenCalled()
    expect(revokedCallback).toHaveBeenCalledTimes(1)

    // Also verify refreshSession handles SESSION_REVOKED API error
    setAuthenticatedUser(sampleUser, 'csrf_xyz')
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/bootstrap/status') return { bootstrapped: true } as never
      throw new ApiError({
        status: 401,
        code: 'SESSION_REVOKED',
        message: '设备会话已被管理员撤销',
        requestId: 'req_rev_1',
        retryable: false,
      })
    })
    await refreshSession(true)
    expect(auth.state.user).toBeNull()
    expect(auth.state.sessionRevoked).toBe(true)
    expect(auth.state.globalError?.code).toBe('SESSION_REVOKED')
  })

  it('does not set globalError when initial unauthenticated /auth/me returns 401 UNAUTHENTICATED', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.endsWith('/api/v1/auth/bootstrap/status')) {
        return new Response(JSON.stringify({ bootstrapped: true, registration_open: false }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      }
      if (url.endsWith('/api/v1/auth/me')) {
        return new Response(
          JSON.stringify({
            code: 'UNAUTHENTICATED',
            message: 'Missing authentication credentials',
            request_id: 'req_test_unauth_401',
            retryable: false,
          }),
          {
            status: 401,
            headers: { 'Content-Type': 'application/json' },
          },
        )
      }
      throw new Error(`unexpected fetch ${url}`)
    })
    vi.stubGlobal('fetch', fetchMock)

    const auth = useAuthStore()
    const redirect = await ensureAuthGuard({
      path: '/overview',
      fullPath: '/overview',
      meta: {},
    } as never)

    expect(redirect).toBe('/login?redirect=%2Foverview')
    expect(auth.isAuthenticated.value).toBe(false)
    expect(auth.state.sessionRevoked).toBe(false)
    expect(auth.state.globalError).toBeNull()
  })
})
