import { describe, expect, it, vi } from 'vitest'
import { ApiClient, ApiError, canonicalizeJson, computeParamsDigest, type ApiSchemas } from '../client'

describe('canonicalizeJson & computeParamsDigest', () => {
  it('sorts object keys deterministically while preserving array order', async () => {
    const a = canonicalizeJson({ z: 1, a: { d: 4, b: [3, 2, 1] }, u: undefined })
    const b = canonicalizeJson({ a: { b: [3, 2, 1], d: 4 }, z: 1 })
    expect(a).toBe('{"a":{"b":[3,2,1],"d":4},"z":1}')
    expect(a).toBe(b)

    const digestA = await computeParamsDigest({ z: 1, a: { d: 4, b: [3, 2, 1] } })
    const digestB = await computeParamsDigest({ a: { b: [3, 2, 1], d: 4 }, z: 1 })
    expect(digestA).toMatch(/^sha256:[0-9a-f]{64}$/)
    expect(digestA).toBe(digestB)
  })
})

describe('ApiClient', () => {
  it('injects CSRF, auto Idempotency-Key, and X-Confirmation-Token on mutating requests', async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers)
      expect(headers.get('X-CSRF-Token')).toBe('csrf-secret')
      expect(headers.get('Idempotency-Key')).toBeTruthy()
      expect(headers.get('X-Confirmation-Token')).toBe('confirm-tok-123456')
      expect(init?.credentials).toBe('include')

      return new Response(
        JSON.stringify({
          status: 'queued',
          status_url: '/api/v1/jobs/job_1',
          job_id: 'job_1',
        }),
        {
          status: 202,
          headers: {
            'Content-Type': 'application/json',
            'X-Request-Id': 'req_test_1',
          },
        },
      )
    })

    const client = new ApiClient({ fetchImpl: fetchMock as unknown as typeof fetch })
    client.setCsrfToken('csrf-secret')

    const res = await client.post('/api/v1/instances/{id}/actions', {
      params: { path: { id: 'inst_1' } },
      body: { action: 'destroy', expected_generation: 1, snapshot_before_destroy: false, cleanup_dns: true, cleanup_static_ip: false },
      confirmationToken: 'confirm-tok-123456',
    })

    expect(res.job_id).toBe('job_1')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('reuses caller-supplied Idempotency-Key and omits CSRF/Idempotency-Key on GET', async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers)
      if (init?.method === 'GET') {
        expect(headers.has('X-CSRF-Token')).toBe(false)
        expect(headers.has('Idempotency-Key')).toBe(false)
        return new Response(JSON.stringify({ bootstrapped: true, registration_open: false }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      }
      expect(headers.get('Idempotency-Key')).toBe('fixed-idem-key-001')
      return new Response(JSON.stringify({ reauthenticated_until: '2026-12-31T10:05:00Z' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    })

    const client = new ApiClient({ fetchImpl: fetchMock as unknown as typeof fetch })
    client.setCsrfToken('csrf-1')
    await client.get('/api/v1/auth/bootstrap/status')
    await client.post('/api/v1/auth/reauth', {
      body: { method: 'password', password: 'correct-horse-battery' },
      idempotencyKey: 'fixed-idem-key-001',
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('parses ErrorResponse, Retry-After, and triggers lifecycle hooks', async () => {
    const onReauthRequired = vi.fn()
    const onRateLimited = vi.fn()

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            code: 'REAUTH_REQUIRED',
            message: '请完成 5 分钟安全重认证',
            request_id: 'req_reauth_1',
            retryable: false,
            details: null,
          }),
          { status: 403, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            code: 'RATE_LIMITED',
            message: '请求过于频繁',
            request_id: 'req_rate_2',
            retryable: true,
            details: null,
          }),
          {
            status: 429,
            headers: { 'Content-Type': 'application/json', 'Retry-After': '12' },
          },
        ),
      )

    const client = new ApiClient({
      fetchImpl: fetchMock as unknown as typeof fetch,
      hooks: { onReauthRequired, onRateLimited },
    })

    await expect(client.get('/api/v1/auth/me')).rejects.toMatchObject({
      name: 'ApiError',
      status: 403,
      code: 'REAUTH_REQUIRED',
      requestId: 'req_reauth_1',
    })
    expect(onReauthRequired).toHaveBeenCalledTimes(1)

    try {
      await client.get('/api/v1/auth/me')
      expect.unreachable('should throw ApiError')
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError)
      const apiErr = err as ApiError
      expect(apiErr.status).toBe(429)
      expect(apiErr.retryAfterSeconds).toBe(12)
      expect(apiErr.retryable).toBe(true)
    }
    expect(onRateLimited).toHaveBeenCalledTimes(1)
  })

  it('supports reconciled maintenance, reconciliation, reveal-rdp endpoints and unified schema enums', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            instance_id: 'inst_win_1',
            instance_generation: 2,
            username: 'Administrator',
            rdp_host: '203.0.113.10',
            rdp_port: 3389,
            plaintext_password: 'ephemeral-rdp-password',
            retrieved_at: '2026-12-31T10:20:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            enabled: true,
            reason: 'backup restore',
            activated_by_user_id: 'usr_admin',
            activated_at: '2026-12-31T10:21:00Z',
            updated_at: '2026-12-31T10:21:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            mutations_paused: false,
            pause_reason: null,
            last_restore_at: '2026-12-31T10:15:00Z',
            last_reconciled_at: '2026-12-31T10:22:00Z',
            reconciliation_running: false,
            frozen_grants_count: 0,
            unknown_jobs_count: 0,
            reconciling_countdowns_count: 0,
            updated_at: '2026-12-31T10:22:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )

    const client = new ApiClient({ fetchImpl: fetchMock as unknown as typeof fetch })
    const rdp = await client.post('/api/v1/instances/{id}/access/reveal-rdp', {
      params: { path: { id: 'inst_win_1' } },
      body: { expected_generation: 2 },
      confirmationToken: 'confirm-tok-rdp-01',
    })
    expect(rdp.plaintext_password).toBe('ephemeral-rdp-password')

    const maint = await client.post('/api/v1/system/maintenance', {
      body: { enabled: true, reason: 'backup restore' },
      confirmationToken: 'confirm-tok-maint-01',
    })
    expect(maint.enabled).toBe(true)

    const recon = await client.post('/api/v1/system/reconciliation/resume-mutations', {
      body: { confirm_reconciliation_reviewed: true },
      confirmationToken: 'confirm-tok-recon-01',
    })
    expect(recon.mutations_paused).toBe(false)

    // Compile-time assertions for reconciled enum & schema contracts
    const jobStatus: ApiSchemas['JobStatus'] = 'waiting_verification'
    const jobUnknown: ApiSchemas['JobStatus'] = 'unknown_outcome'
    const costStatus: ApiSchemas['CostDataStatus'] = 'delayed'
    const fwRule: ApiSchemas['FirewallRule'] = {
      protocol: 'icmpv6',
      from_port: -1,
      to_port: -1,
      cidrs: [],
      ipv6_cidrs: ['::/0'],
    }
    const trafficReq: ApiSchemas['CreateTrafficRuleRequest'] = {
      scope_type: 'shared_pool',
      scope_id: 'pool_1',
      enabled: true,
      auto_destroy_enabled: true,
      countdown_minutes: 30,
      tiers: [{ tier_order: 1, threshold_kind: 'percent_bps', threshold_value: 8500, reserve_bytes: 0, action_mode: 'notify_only' }],
      accelerate_collection: true,
      block_create_on_exceed: true,
      authorized_instance_ids: ['inst_1'],
      action_mode: 'stop_then_delay_destroy',
    }
    expect([jobStatus, jobUnknown, costStatus, fwRule.protocol, trafficReq.action_mode]).toEqual([
      'waiting_verification',
      'unknown_outcome',
      'delayed',
      'icmpv6',
      'stop_then_delay_destroy',
    ])
  })
})
