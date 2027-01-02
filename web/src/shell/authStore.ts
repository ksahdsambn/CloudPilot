import { computed, reactive } from 'vue'
import type { RouteLocationNormalized } from 'vue-router'
import {
  ApiError,
  apiClient,
  type ApiSchemas,
  type UserProfile,
  type UserRole,
} from '@/api/client'
import {
  connectEventStream,
  type EventStreamHandle,
  type EventStreamOptions,
  type SseEnvelope,
} from '@/api/sse'
import { isRoleAllowed } from './nav'

export type SseConnectionStatus = 'connecting' | 'connected' | 'reconnecting' | 'closed'
export type ReauthRequest = ApiSchemas['ReauthRequest']
export type ReauthResponse = ApiSchemas['ReauthResponse']

export interface AuthState {
  user: UserProfile | null
  bootstrapped: boolean | null
  initialized: boolean
  loading: boolean
  globalError: ApiError | null
  retryingError: boolean
  liveAnnouncement: string
  liveUrgency: 'polite' | 'assertive'
  sseStatus: SseConnectionStatus
  lastEventAt: string | null
  dataUpdatedAt: string | null
  resyncNeeded: boolean
  sessionRevoked: boolean
  sessionRevokedReason: string | null
  reauthModalOpen: boolean
  reauthActionLabel: string | null
}

const state = reactive<AuthState>({
  user: null,
  bootstrapped: null,
  initialized: false,
  loading: false,
  globalError: null,
  retryingError: false,
  liveAnnouncement: '',
  liveUrgency: 'polite',
  sseStatus: 'closed',
  lastEventAt: null,
  dataUpdatedAt: null,
  resyncNeeded: false,
  sessionRevoked: false,
  sessionRevokedReason: null,
  reauthModalOpen: false,
  reauthActionLabel: null,
})

let refreshInFlight: Promise<void> | null = null
let activeRetryAction: (() => void | Promise<void>) | null = null
let activeSseHandle: EventStreamHandle | null = null
let activeSseOptions: Partial<EventStreamOptions> | undefined
let sessionRevokedHandler: ((reason: string) => void) | null = null
let pendingReauthResolvers: Array<(verified: boolean) => void> = []
const sseSubscribers = new Set<(event: SseEnvelope) => void>()

export function setGlobalError(
  error: ApiError | null,
  retryAction?: (() => void | Promise<void>) | null,
): void {
  state.globalError = error
  activeRetryAction = error ? (retryAction ?? null) : null
  if (error) {
    state.liveUrgency = error.status === 429 || error.status >= 400 ? 'assertive' : 'polite'
    state.liveAnnouncement = `${error.message}${error.requestId ? ` (Request ID: ${error.requestId})` : ''}`
  }
}

export async function retryGlobalError(): Promise<boolean> {
  if (!activeRetryAction) {
    return false
  }
  const fn = activeRetryAction
  state.retryingError = true
  try {
    await fn()
    if (state.globalError) {
      setGlobalError(null)
    }
    return true
  } catch (err) {
    if (err instanceof ApiError) {
      setGlobalError(err, fn)
    }
    return false
  } finally {
    state.retryingError = false
  }
}

export function announceStatus(
  message: string,
  urgency: 'polite' | 'assertive' = 'polite',
): void {
  state.liveUrgency = urgency
  state.liveAnnouncement = message
}

export function markDataFresh(timestamp?: string): void {
  state.dataUpdatedAt = timestamp ?? new Date().toISOString()
}

export function setAuthenticatedUser(user: UserProfile | null, csrfToken?: string | null): void {
  state.user = user
  state.initialized = true
  if (user) {
    state.sessionRevoked = false
    state.sessionRevokedReason = null
    if (state.globalError?.status === 401) {
      setGlobalError(null)
    }
    if (!state.dataUpdatedAt) {
      markDataFresh()
    }
  } else {
    stopEventStream()
  }
  if (csrfToken !== undefined) {
    apiClient.setCsrfToken(csrfToken)
  }
}

export function isReauthenticated(nowMs = Date.now()): boolean {
  const until = state.user?.reauthenticated_until
  if (!until) return false
  const parsed = Date.parse(until)
  return Number.isFinite(parsed) && parsed > nowMs
}

export function reauthRemainingSeconds(nowMs = Date.now()): number {
  const until = state.user?.reauthenticated_until
  if (!until) return 0
  const parsed = Date.parse(until)
  if (!Number.isFinite(parsed) || parsed <= nowMs) return 0
  return Math.ceil((parsed - nowMs) / 1000)
}

export function setReauthenticatedUntil(until: string | null): void {
  if (!state.user) return
  state.user = {
    ...state.user,
    reauthenticated_until: until,
  }
}

export async function performReauth(payload: ReauthRequest): Promise<ReauthResponse> {
  const res = await apiClient.post('/api/v1/auth/reauth', { body: payload })
  setReauthenticatedUntil(res.reauthenticated_until)
  announceStatus('5 分钟安全重认证已完成', 'polite')
  return res
}

export function openReauthModal(actionLabel?: string): Promise<boolean> {
  if (isReauthenticated()) {
    return Promise.resolve(true)
  }
  state.reauthActionLabel = actionLabel ?? null
  state.reauthModalOpen = true
  announceStatus('请完成 5 分钟安全重认证以继续高危操作', 'assertive')
  return new Promise<boolean>((resolve) => {
    pendingReauthResolvers.push(resolve)
  })
}

export function closeReauthModal(verified = false): void {
  state.reauthModalOpen = false
  state.reauthActionLabel = null
  const resolvers = pendingReauthResolvers
  pendingReauthResolvers = []
  for (const resolve of resolvers) {
    resolve(verified)
  }
}

export function setSessionRevokedHandler(handler: ((reason: string) => void) | null): void {
  sessionRevokedHandler = handler
}

export function handleSessionRevoked(reason = '当前会话已失效或被撤销，请重新登录'): void {
  stopEventStream()
  state.user = null
  state.initialized = true
  state.sessionRevoked = true
  state.sessionRevokedReason = reason
  apiClient.setCsrfToken(null)
  closeReauthModal(false)
  setGlobalError(
    new ApiError({
      status: 401,
      code: 'SESSION_REVOKED',
      message: reason,
      requestId: '',
      retryable: false,
    }),
  )
  announceStatus(reason, 'assertive')
  sessionRevokedHandler?.(reason)
}

export function subscribeSseEvents(listener: (event: SseEnvelope) => void): () => void {
  sseSubscribers.add(listener)
  return () => {
    sseSubscribers.delete(listener)
  }
}

export function startEventStream(
  options: Partial<EventStreamOptions> = {},
): EventStreamHandle | null {
  if (activeSseHandle) {
    return activeSseHandle
  }
  activeSseOptions = options
  const handle = connectEventStream({
    ...options,
    onStatusChange: (status) => {
      state.sseStatus = status
      if (status === 'connected') {
        announceStatus('实时事件流已连接', 'polite')
      } else if (status === 'reconnecting') {
        announceStatus('实时事件连接中断，正在自动重连', 'polite')
      }
      options.onStatusChange?.(status)
    },
    onEvent: (event) => {
      const ts = event.occurred_at || new Date().toISOString()
      state.lastEventAt = ts
      markDataFresh(ts)
      if (event.event_type === 'countdown.updated' || event.event_type === 'traffic.breaker_updated') {
        announceStatus(`收到实时状态变更事件：${event.event_type}`, 'assertive')
      }
      for (const listener of sseSubscribers) {
        listener(event)
      }
      options.onEvent?.(event)
    },
    onResyncRequired: (event) => {
      state.resyncNeeded = true
      announceStatus('事件缓冲已回绕，建议刷新页面数据以保持一致', 'assertive')
      options.onResyncRequired?.(event)
    },
    onSessionRevoked: (event) => {
      options.onSessionRevoked?.(event)
      handleSessionRevoked('会话已被安全策略撤销，请重新登录')
    },
  })
  activeSseHandle = handle
  return handle
}

export function stopEventStream(): void {
  if (activeSseHandle) {
    activeSseHandle.close()
    activeSseHandle = null
  }
  state.sseStatus = 'closed'
}

export function reconnectEventStream(
  options?: Partial<EventStreamOptions>,
): EventStreamHandle | null {
  stopEventStream()
  return startEventStream(options ?? activeSseOptions)
}

export function canAccessRoles(
  role: UserRole | null | undefined,
  allowedRoles?: readonly UserRole[],
): boolean {
  return isRoleAllowed(role, allowedRoles)
}

export async function refreshSession(force = false): Promise<void> {
  if (refreshInFlight && !force) {
    return refreshInFlight
  }
  refreshInFlight = (async () => {
    state.loading = true
    try {
      try {
        const bootstrap = await apiClient.get('/api/v1/auth/bootstrap/status', {
          suppressGlobalError: true,
        })
        state.bootstrapped = bootstrap.bootstrapped
      } catch {
        // Keep bootstrapped null if probe fails (e.g. offline/unit test)
      }

      if (state.bootstrapped === false) {
        state.user = null
        state.initialized = true
        return
      }

      try {
        const me = await apiClient.get('/api/v1/auth/me', {
          suppressGlobalError: true,
        })
        state.user = me
        state.sessionRevoked = false
        state.sessionRevokedReason = null
        state.resyncNeeded = false
        if (state.globalError?.status === 401) {
          setGlobalError(null)
        }
        markDataFresh()
      } catch (err) {
        if (err instanceof ApiError && err.code === 'SESSION_REVOKED') {
          handleSessionRevoked(err.message)
        } else {
          state.user = null
        }
      } finally {
        state.initialized = true
      }
    } finally {
      state.loading = false
      refreshInFlight = null
    }
  })()

  return refreshInFlight
}

export async function logout(): Promise<void> {
  try {
    await apiClient.post('/api/v1/auth/logout')
  } finally {
    stopEventStream()
    state.user = null
    state.sessionRevoked = false
    state.sessionRevokedReason = null
    apiClient.setCsrfToken(null)
    closeReauthModal(false)
  }
}

export async function ensureAuthGuard(to: RouteLocationNormalized): Promise<true | string> {
  const isPublic = Boolean(to.meta.public)
  const roles = to.meta.roles as UserRole[] | undefined

  if (!state.initialized) {
    await refreshSession()
  }

  if (state.bootstrapped === false && to.path !== '/bootstrap') {
    return '/bootstrap'
  }

  if (state.bootstrapped === true && to.path === '/bootstrap') {
    return state.user ? '/overview' : '/login'
  }

  if (!state.user && !state.sessionRevoked && state.globalError?.status === 401) {
    setGlobalError(null)
  }

  if (isPublic) {
    if (state.user && (to.path === '/login' || to.path === '/bootstrap')) {
      return '/overview'
    }
    return true
  }

  if (!state.user) {
    return `/login?redirect=${encodeURIComponent(to.fullPath)}`
  }

  if (!canAccessRoles(state.user.role, roles)) {
    return '/403'
  }

  return true
}

export function resetAuthStoreForTest(): void {
  stopEventStream()
  state.user = null
  state.bootstrapped = null
  state.initialized = false
  state.loading = false
  state.globalError = null
  state.retryingError = false
  state.liveAnnouncement = ''
  state.liveUrgency = 'polite'
  state.sseStatus = 'closed'
  state.lastEventAt = null
  state.dataUpdatedAt = null
  state.resyncNeeded = false
  state.sessionRevoked = false
  state.sessionRevokedReason = null
  state.reauthModalOpen = false
  state.reauthActionLabel = null
  activeRetryAction = null
  sessionRevokedHandler = null
  pendingReauthResolvers = []
  sseSubscribers.clear()
  apiClient.setCsrfToken(null)
}

export function useAuthStore() {
  const role = computed<UserRole | null>(() => state.user?.role ?? null)
  const isAuthenticated = computed(() => state.user !== null)
  const isSuperAdmin = computed(() => state.user?.role === 'super_admin')
  const isReadonly = computed(() => state.user?.role === 'readonly')
  const hasRetryAction = computed(() => activeRetryAction !== null)
  const reauthenticated = computed(() => isReauthenticated())

  return {
    state,
    role,
    isAuthenticated,
    isSuperAdmin,
    isReadonly,
    hasRetryAction,
    reauthenticated,
    refreshSession,
    logout,
    setAuthenticatedUser,
    setGlobalError,
    retryGlobalError,
    announceStatus,
    markDataFresh,
    isReauthenticated,
    reauthRemainingSeconds,
    setReauthenticatedUntil,
    performReauth,
    openReauthModal,
    closeReauthModal,
    handleSessionRevoked,
    startEventStream,
    stopEventStream,
    reconnectEventStream,
    subscribeSseEvents,
    canAccess: (allowedRoles?: readonly UserRole[]) =>
      canAccessRoles(state.user?.role, allowedRoles),
  }
}

apiClient.setHooks({
  onUnauthorized: (error) => {
    if (state.user !== null || error.code === 'SESSION_REVOKED') {
      handleSessionRevoked(error.message || '会话已过期或被撤销，请重新登录')
    } else {
      state.user = null
      apiClient.setCsrfToken(null)
    }
  },
  onReauthRequired: (error) => {
    setReauthenticatedUntil(null)
    void openReauthModal(error.message || '此高危操作需要 5 分钟安全重认证')
  },
  onRateLimited: (error) => {
    const wait = error.retryAfterSeconds ? `${error.retryAfterSeconds} 秒` : '稍后'
    announceStatus(`请求触发限流（429），请在 ${wait} 后重试`, 'assertive')
  },
  onRequestError: (error) => {
    if (error.status === 401 && state.user === null && error.code !== 'SESSION_REVOKED') {
      return
    }
    setGlobalError(error)
  },
})
