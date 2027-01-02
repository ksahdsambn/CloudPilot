import type { components, paths } from './schema'

export type ApiPaths = paths
export type ApiSchemas = components['schemas']
export type ErrorResponse = components['schemas']['ErrorResponse']
export type ErrorDetail = components['schemas']['ErrorDetail']
export type UserRole = components['schemas']['UserRole']
export type UserProfile = components['schemas']['UserProfile']

export type HttpMethod = 'get' | 'post' | 'put' | 'patch' | 'delete'

type OperationOf<P extends keyof paths, M extends HttpMethod> = Exclude<paths[P][M], undefined>

export type PathsWithMethod<M extends HttpMethod> = {
  [P in keyof paths]: [OperationOf<P, M>] extends [never] ? never : P
}[keyof paths]

type SuccessStatus = 200 | 201 | 202 | 204

type ExtractResponseBody<Res> = Res extends { content: { 'application/json': infer Json } }
  ? Json
  : Res extends { content: { 'text/plain': infer Text } }
    ? Text
    : void

export type OperationResponse<Op> = Op extends { responses: infer R }
  ? [keyof R & SuccessStatus] extends [never]
    ? void
    : {
        [S in keyof R & SuccessStatus]: ExtractResponseBody<R[S]>
      }[keyof R & SuccessStatus]
  : void

type ExtractPathParams<Op> = Op extends { parameters: { path: infer P } }
  ? [P] extends [never]
    ? never
    : P
  : never

type ExtractQueryParams<Op> = Op extends { parameters: { query?: infer Q } }
  ? [Exclude<Q, undefined>] extends [never]
    ? never
    : Exclude<Q, undefined>
  : never

type ExtractJsonBody<Op> = Op extends {
  requestBody: { content: { 'application/json': infer B } }
}
  ? B
  : Op extends {
        requestBody?: { content: { 'application/json': infer B } }
      }
    ? B
    : never

export interface RequestParams<Op> {
  path?: [ExtractPathParams<Op>] extends [never] ? Record<string, string | number> : ExtractPathParams<Op>
  query?: [ExtractQueryParams<Op>] extends [never] ? Record<string, unknown> : ExtractQueryParams<Op>
}

export interface ApiRequestOptions<Op = unknown> {
  params?: RequestParams<Op>
  body?: [ExtractJsonBody<Op>] extends [never] ? unknown : ExtractJsonBody<Op>
  headers?: Record<string, string>
  signal?: AbortSignal
  /** Explicit Idempotency-Key; auto-generated on mutating requests when omitted unless autoIdempotency is false. */
  idempotencyKey?: string
  /** Set false to suppress automatic Idempotency-Key generation on mutating requests. */
  autoIdempotency?: boolean
  /** Single-use 5-minute X-Confirmation-Token for high-risk actions. */
  confirmationToken?: string
  /** Explicit X-Request-Id header if caller wants correlation before response arrives. */
  requestId?: string
  /** Set true to skip the global onRequestError hook (e.g. silent auth probes or views with local ErrorBanner). */
  suppressGlobalError?: boolean
}

type HasRequiredBody<Op> = Op extends { requestBody: { content: { 'application/json': unknown } } } ? true : false
type HasRequiredPath<Op> = [ExtractPathParams<Op>] extends [never] ? false : true
type NeedsOptions<Op> = HasRequiredBody<Op> extends true
  ? true
  : HasRequiredPath<Op> extends true
    ? true
    : false

export type ApiCallArgs<P extends keyof paths, M extends HttpMethod> =
  NeedsOptions<OperationOf<P, M>> extends true
    ? [options: ApiRequestOptions<OperationOf<P, M>>]
    : [options?: ApiRequestOptions<OperationOf<P, M>>]

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly requestId: string
  readonly retryable: boolean
  readonly details: ErrorDetail[] | null
  readonly retryAfterSeconds: number | null

  constructor(init: {
    status: number
    code: string
    message: string
    requestId: string
    retryable: boolean
    details?: ErrorDetail[] | null
    retryAfterSeconds?: number | null
  }) {
    super(init.message)
    this.name = 'ApiError'
    this.status = init.status
    this.code = init.code
    this.requestId = init.requestId
    this.retryable = init.retryable
    this.details = init.details ?? null
    this.retryAfterSeconds = init.retryAfterSeconds ?? null
  }
}

export interface ApiClientHooks {
  onUnauthorized?: (error: ApiError) => void
  onReauthRequired?: (error: ApiError) => void
  onConfirmationRequired?: (error: ApiError) => void
  onRateLimited?: (error: ApiError) => void
  onRequestError?: (error: ApiError) => void
}

export interface ApiClientConfig {
  baseUrl?: string
  fetchImpl?: typeof fetch
  hooks?: ApiClientHooks
}

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

export function generateIdempotencyKey(): string {
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.randomUUID === 'function') {
    return globalThis.crypto.randomUUID()
  }
  const bytes = new Uint8Array(16)
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(bytes)
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Math.floor(Math.random() * 256)
    }
  }
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

function sortJsonValue(value: unknown): unknown {
  if (value === null || typeof value !== 'object') {
    return value
  }
  if (Array.isArray(value)) {
    return value.map(sortJsonValue)
  }
  const record = value as Record<string, unknown>
  const sorted: Record<string, unknown> = {}
  for (const key of Object.keys(record).sort()) {
    const val = record[key]
    if (val !== undefined) {
      sorted[key] = sortJsonValue(val)
    }
  }
  return sorted
}

/**
 * Produces deterministic UTF-8 compact JSON with lexicographically sorted object keys
 * matching design/http/README.md §1.2.3.
 */
export function canonicalizeJson(value: unknown): string {
  return JSON.stringify(sortJsonValue(value))
}

/**
 * Computes "sha256:<64-hex>" digest of canonicalized parameters for POST /api/v1/auth/confirmations.
 */
export async function computeParamsDigest(params: unknown): Promise<string> {
  const canonical = canonicalizeJson(params)
  const encoded = new TextEncoder().encode(canonical)
  if (typeof globalThis.crypto?.subtle?.digest !== 'function') {
    throw new Error('WebCrypto subtle.digest is unavailable in this environment')
  }
  const hashBuffer = await globalThis.crypto.subtle.digest('SHA-256', encoded)
  const hashBytes = new Uint8Array(hashBuffer)
  const hex = Array.from(hashBytes, (b) => b.toString(16).padStart(2, '0')).join('')
  return `sha256:${hex}`
}

function resolveUrl(
  baseUrl: string,
  pathTemplate: string,
  pathParams?: Record<string, string | number>,
  queryParams?: Record<string, unknown>,
): string {
  let resolvedPath = pathTemplate
  if (pathParams) {
    for (const [key, value] of Object.entries(pathParams)) {
      resolvedPath = resolvedPath.replace(`{${key}}`, encodeURIComponent(String(value)))
    }
  }

  const normalizedBase = baseUrl.endsWith('/') ? baseUrl.slice(0, -1) : baseUrl
  const urlPath = `${normalizedBase}${resolvedPath}`

  if (!queryParams) {
    return urlPath
  }

  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(queryParams)) {
    if (value === undefined || value === null) {
      continue
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        if (item !== undefined && item !== null) {
          search.append(key, String(item))
        }
      }
    } else {
      search.set(key, String(value))
    }
  }
  const qs = search.toString()
  return qs ? `${urlPath}?${qs}` : urlPath
}

function parseRetryAfter(headerVal: string | null): number | null {
  if (!headerVal) return null
  const parsed = Number.parseInt(headerVal.trim(), 10)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null
}

function isErrorResponsePayload(value: unknown): value is ErrorResponse {
  if (!value || typeof value !== 'object') return false
  const obj = value as Record<string, unknown>
  return (
    typeof obj.code === 'string' &&
    typeof obj.message === 'string' &&
    typeof obj.request_id === 'string' &&
    typeof obj.retryable === 'boolean'
  )
}

export class ApiClient {
  private readonly baseUrl: string
  private readonly fetchFn: typeof fetch
  private hooks: ApiClientHooks
  private csrfToken: string | null = null
  private bearerToken: string | null = null

  constructor(config: ApiClientConfig = {}) {
    this.baseUrl = config.baseUrl ?? (import.meta.env.VITE_API_BASE_URL || '')
    this.fetchFn = config.fetchImpl ?? ((input, init) => globalThis.fetch(input, init))
    this.hooks = config.hooks ?? {}
  }

  setHooks(hooks: ApiClientHooks): void {
    this.hooks = hooks
  }

  setCsrfToken(token: string | null): void {
    this.csrfToken = token
  }

  getCsrfToken(): string | null {
    return this.csrfToken
  }

  setBearerToken(token: string | null): void {
    this.bearerToken = token
  }

  async request<P extends keyof paths, M extends HttpMethod>(
    method: M,
    path: P,
    options?: ApiRequestOptions<OperationOf<P, M>>,
  ): Promise<OperationResponse<OperationOf<P, M>>> {
    const upperMethod = method.toUpperCase()
    const isMutating = MUTATING_METHODS.has(upperMethod)

    const url = resolveUrl(
      this.baseUrl,
      String(path),
      options?.params?.path as Record<string, string | number> | undefined,
      options?.params?.query as Record<string, unknown> | undefined,
    )

    const headers = new Headers(options?.headers)
    headers.set('Accept', 'application/json')

    if (options?.requestId) {
      headers.set('X-Request-Id', options.requestId)
    }

    if (this.bearerToken) {
      headers.set('Authorization', `Bearer ${this.bearerToken}`)
    } else if (isMutating && this.csrfToken && !headers.has('X-CSRF-Token')) {
      headers.set('X-CSRF-Token', this.csrfToken)
    }

    if (isMutating) {
      if (options?.idempotencyKey) {
        headers.set('Idempotency-Key', options.idempotencyKey)
      } else if (options?.autoIdempotency !== false && !headers.has('Idempotency-Key')) {
        headers.set('Idempotency-Key', generateIdempotencyKey())
      }
    }

    if (options?.confirmationToken) {
      headers.set('X-Confirmation-Token', options.confirmationToken)
    }

    let body: BodyInit | undefined
    if (options?.body !== undefined) {
      if (!headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json')
      }
      body = typeof options.body === 'string' ? options.body : JSON.stringify(options.body)
    }

    const response = await this.fetchFn(url, {
      method: upperMethod,
      headers,
      body,
      credentials: this.bearerToken ? 'omit' : 'include',
      signal: options?.signal,
    })

    const headerRequestId = response.headers.get('X-Request-Id') ?? ''
    const retryAfterSeconds = parseRetryAfter(response.headers.get('Retry-After'))

    if (!response.ok) {
      let rawText = ''
      let parsed: unknown = null
      try {
        rawText = await response.text()
        parsed = rawText ? (JSON.parse(rawText) as unknown) : null
      } catch {
        parsed = null
      }

      const apiError = isErrorResponsePayload(parsed)
        ? new ApiError({
            status: response.status,
            code: parsed.code,
            message: parsed.message,
            requestId: parsed.request_id || headerRequestId,
            retryable: parsed.retryable,
            details: parsed.details ?? null,
            retryAfterSeconds,
          })
        : new ApiError({
            status: response.status,
            code: response.status === 429 ? 'RATE_LIMITED' : `HTTP_${response.status}`,
            message: rawText || response.statusText || `请求失败 (${response.status})`,
            requestId: headerRequestId,
            retryable: response.status >= 500 || response.status === 429,
            details: null,
            retryAfterSeconds,
          })

      if (apiError.status === 401 || apiError.code === 'SESSION_REVOKED') {
        this.hooks.onUnauthorized?.(apiError)
      } else if (apiError.code === 'REAUTH_REQUIRED') {
        this.hooks.onReauthRequired?.(apiError)
      } else if (
        apiError.code === 'CONFIRMATION_TOKEN_REQUIRED' ||
        apiError.code === 'CONFIRMATION_TOKEN_INVALID'
      ) {
        this.hooks.onConfirmationRequired?.(apiError)
      } else if (apiError.status === 429) {
        this.hooks.onRateLimited?.(apiError)
      }

      if (!options?.suppressGlobalError) {
        this.hooks.onRequestError?.(apiError)
      }
      throw apiError
    }

    if (response.status === 204) {
      return undefined as OperationResponse<OperationOf<P, M>>
    }

    const contentType = response.headers.get('Content-Type') ?? ''
    if (contentType.includes('application/json')) {
      const data = (await response.json()) as unknown
      if (data && typeof data === 'object' && 'csrf_token' in data) {
        const token = (data as { csrf_token?: unknown }).csrf_token
        if (typeof token === 'string' && token.length > 0) {
          this.setCsrfToken(token)
        }
      }
      return data as OperationResponse<OperationOf<P, M>>
    }

    const text = await response.text()
    return (text.length > 0 ? text : undefined) as OperationResponse<OperationOf<P, M>>
  }

  get<P extends PathsWithMethod<'get'>>(
    path: P,
    ...args: ApiCallArgs<P, 'get'>
  ): Promise<OperationResponse<OperationOf<P, 'get'>>> {
    return this.request('get', path, args[0])
  }

  post<P extends PathsWithMethod<'post'>>(
    path: P,
    ...args: ApiCallArgs<P, 'post'>
  ): Promise<OperationResponse<OperationOf<P, 'post'>>> {
    return this.request('post', path, args[0])
  }

  put<P extends PathsWithMethod<'put'>>(
    path: P,
    ...args: ApiCallArgs<P, 'put'>
  ): Promise<OperationResponse<OperationOf<P, 'put'>>> {
    return this.request('put', path, args[0])
  }

  patch<P extends PathsWithMethod<'patch'>>(
    path: P,
    ...args: ApiCallArgs<P, 'patch'>
  ): Promise<OperationResponse<OperationOf<P, 'patch'>>> {
    return this.request('patch', path, args[0])
  }

  delete<P extends PathsWithMethod<'delete'>>(
    path: P,
    ...args: ApiCallArgs<P, 'delete'>
  ): Promise<OperationResponse<OperationOf<P, 'delete'>>> {
    return this.request('delete', path, args[0])
  }
}

export const apiClient = new ApiClient()
