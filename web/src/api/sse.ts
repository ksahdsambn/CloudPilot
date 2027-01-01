export type KnownSseEventType =
  | 'ping'
  | 'job.updated'
  | 'batch.updated'
  | 'instance.updated'
  | 'traffic.breaker_updated'
  | 'countdown.updated'
  | 'dns.sync_updated'
  | 'account.sync_updated'
  | 'notification.delivery_updated'
  | 'backup.updated'
  | 'session.revoked'
  | 'resync_required'

export interface SseEnvelope<T = Record<string, unknown>> {
  event_id: string
  event_type: KnownSseEventType | (string & {})
  occurred_at: string
  payload: T
}

export interface EventStreamOptions {
  url?: string
  storageKey?: string
  heartbeatTimeoutMs?: number
  onEvent?: (event: SseEnvelope) => void
  onResyncRequired?: (event: SseEnvelope) => void
  onSessionRevoked?: (event: SseEnvelope) => void
  onStatusChange?: (status: 'connecting' | 'connected' | 'reconnecting' | 'closed') => void
}

const DEFAULT_STORAGE_KEY = 'cp_sse_last_event_id'
const DEFAULT_HEARTBEAT_TIMEOUT_MS = 35_000
const BACKOFF_SCHEDULE_MS = [1000, 2000, 4000, 8000, 16000, 30000]

export function nextBackoffDelayMs(attempt: number): number {
  const base = BACKOFF_SCHEDULE_MS[Math.min(attempt, BACKOFF_SCHEDULE_MS.length - 1)] ?? 30000
  const jitter = 0.8 + Math.random() * 0.4
  return Math.round(base * jitter)
}

export interface EventStreamHandle {
  close: () => void
  getLastEventId: () => string | null
}

/**
 * Connects to GET /api/v1/events/stream with Last-Event-ID persistence,
 * 35s heartbeat watchdog, +/-20% jittered exponential backoff, and auth-revocation stop.
 */
export function connectEventStream(options: EventStreamOptions = {}): EventStreamHandle {
  const baseUrl = options.url ?? '/api/v1/events/stream'
  const storageKey = options.storageKey ?? DEFAULT_STORAGE_KEY
  const heartbeatTimeoutMs = options.heartbeatTimeoutMs ?? DEFAULT_HEARTBEAT_TIMEOUT_MS

  let closed = false
  let attempt = 0
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null
  let heartbeatTimer: ReturnType<typeof setTimeout> | null = null
  let currentSource: EventSource | null = null
  let lastEventId: string | null = null

  try {
    lastEventId = globalThis.sessionStorage?.getItem(storageKey) ?? null
  } catch {
    lastEventId = null
  }

  const clearTimers = () => {
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer)
      reconnectTimer = null
    }
    if (heartbeatTimer !== null) {
      clearTimeout(heartbeatTimer)
      heartbeatTimer = null
    }
  }

  const persistLastEventId = (id: string) => {
    if (!id) return
    lastEventId = id
    try {
      globalThis.sessionStorage?.setItem(storageKey, id)
    } catch {
      // Ignore storage failures in restricted contexts
    }
  }

  const resetHeartbeat = () => {
    if (heartbeatTimer !== null) {
      clearTimeout(heartbeatTimer)
    }
    heartbeatTimer = setTimeout(() => {
      if (closed) return
      currentSource?.close()
      currentSource = null
      scheduleReconnect()
    }, heartbeatTimeoutMs)
  }

  const scheduleReconnect = () => {
    if (closed) return
    options.onStatusChange?.('reconnecting')
    const delay = nextBackoffDelayMs(attempt)
    attempt += 1
    reconnectTimer = setTimeout(() => {
      if (!closed) connect()
    }, delay)
  }

  const handleMessage = (rawData: string, fallbackId?: string) => {
    resetHeartbeat()
    try {
      const parsed = JSON.parse(rawData) as SseEnvelope
      if (parsed.event_id) {
        persistLastEventId(parsed.event_id)
      } else if (fallbackId) {
        persistLastEventId(fallbackId)
      }

      if (parsed.event_type === 'session.revoked') {
        options.onSessionRevoked?.(parsed)
        close()
        return
      }
      if (parsed.event_type === 'resync_required') {
        options.onResyncRequired?.(parsed)
        return
      }
      if (parsed.event_type !== 'ping') {
        options.onEvent?.(parsed)
      }
    } catch {
      // Ignore malformed SSE payload
    }
  }

  const connect = () => {
    if (closed || typeof globalThis.EventSource === 'undefined') {
      return
    }
    clearTimers()
    options.onStatusChange?.('connecting')

    const url = lastEventId
      ? `${baseUrl}${baseUrl.includes('?') ? '&' : '?'}after_event_id=${encodeURIComponent(lastEventId)}`
      : baseUrl

    const source = new globalThis.EventSource(url, { withCredentials: true })
    currentSource = source

    source.onopen = () => {
      attempt = 0
      options.onStatusChange?.('connected')
      resetHeartbeat()
    }

    const eventTypes: KnownSseEventType[] = [
      'ping',
      'job.updated',
      'batch.updated',
      'instance.updated',
      'traffic.breaker_updated',
      'countdown.updated',
      'dns.sync_updated',
      'account.sync_updated',
      'notification.delivery_updated',
      'backup.updated',
      'session.revoked',
      'resync_required',
    ]

    for (const type of eventTypes) {
      source.addEventListener(type, (evt) => {
        const msgEvent = evt as MessageEvent<string>
        handleMessage(msgEvent.data, msgEvent.lastEventId)
      })
    }

    source.onmessage = (evt) => {
      handleMessage(evt.data, evt.lastEventId)
    }

    source.onerror = () => {
      source.close()
      currentSource = null
      clearTimers()
      scheduleReconnect()
    }
  }

  const close = () => {
    closed = true
    clearTimers()
    currentSource?.close()
    currentSource = null
    options.onStatusChange?.('closed')
  }

  connect()

  return {
    close,
    getLastEventId: () => lastEventId,
  }
}
