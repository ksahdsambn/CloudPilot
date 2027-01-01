import { apiClient, type ApiSchemas } from '@/api/client'
import { isReauthenticated, openReauthModal } from '@/shell/authStore'
import { canonicalParamsDigest } from './helpers'

export async function ensureTrafficReauth(actionLabel: string): Promise<boolean> {
  if (isReauthenticated()) {
    return true
  }
  return openReauthModal(actionLabel)
}

export async function acquireTrafficConfirmationToken(opts: {
  action: string
  actionLabel: string
  resources: ApiSchemas['ResourceGenerationRef'][]
  params: unknown
}): Promise<string | null> {
  const ok = await ensureTrafficReauth(opts.actionLabel)
  if (!ok) {
    return null
  }
  const params_digest = await canonicalParamsDigest(opts.params)
  const res = await apiClient.post('/api/v1/auth/confirmations', {
    body: {
      action: opts.action,
      resources: opts.resources,
      params_digest,
    },
  })
  return res.confirmation_token
}

export const trafficApi = {
  async getOverview(scope?: 'global' | 'personal'): Promise<ApiSchemas['OverviewResponse']> {
    return apiClient.get('/api/v1/overview', {
      params: { query: scope ? { scope } : undefined },
    })
  },

  async listInstances(query?: { limit?: number; cursor?: string }) {
    return apiClient.get('/api/v1/instances', { params: { query } })
  },

  async listUsers(query?: { limit?: number; cursor?: string }) {
    return apiClient.get('/api/v1/users', { params: { query } })
  },

  async getMyTrafficSummary(period?: string): Promise<ApiSchemas['UserTrafficSummary']> {
    return apiClient.get('/api/v1/traffic/me/summary', {
      params: { query: period ? { period } : undefined },
    })
  },

  async getUserTrafficSummary(
    userId: string,
    period?: string,
  ): Promise<ApiSchemas['UserTrafficSummary']> {
    return apiClient.get('/api/v1/traffic/users/{user_id}/summary', {
      params: {
        path: { user_id: userId },
        query: period ? { period } : undefined,
      },
    })
  },

  async getInstanceTraffic(
    id: string,
    query?: {
      preset?: 'this_month' | 'last_24h' | 'last_30d' | 'custom'
      start?: string
      end?: string
    },
  ): Promise<ApiSchemas['InstanceTrafficSummary']> {
    return apiClient.get('/api/v1/traffic/instances/{id}', {
      params: { path: { id }, query },
    })
  },

  async getInstanceTrafficBuckets(
    id: string,
    query?: {
      granularity?: '300s' | 'hourly' | 'daily'
      start?: string
      end?: string
      limit?: number
      cursor?: string
      sort_by?: 'bucket_start'
      sort_dir?: 'asc' | 'desc'
    },
  ) {
    return apiClient.get('/api/v1/traffic/instances/{id}/buckets', {
      params: { path: { id }, query },
    })
  },

  async exportInstanceTraffic(
    id: string,
    query?: { format?: 'csv' | 'json'; start?: string; end?: string },
  ) {
    return apiClient.get('/api/v1/traffic/instances/{id}/export', {
      params: { path: { id }, query },
      headers: query?.format === 'csv' ? { Accept: 'text/csv, application/json' } : undefined,
    })
  },

  async refreshInstanceTraffic(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/traffic/instances/{id}/refresh', {
      params: { path: { id } },
    })
  },

  async listSharedPools(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'period' | 'region' | 'used_bytes'
    sort_dir?: 'asc' | 'desc'
    account_id?: string
    period?: string
  }) {
    return apiClient.get('/api/v1/traffic/pools', { params: { query } })
  },

  async getSharedPool(id: string): Promise<ApiSchemas['SharedTrafficPool']> {
    return apiClient.get('/api/v1/traffic/pools/{id}', { params: { path: { id } } })
  },

  async getSharedPoolLedger(
    id: string,
    query?: { limit?: number; cursor?: string; sort_by?: 'occurred_at'; sort_dir?: 'asc' | 'desc' },
  ) {
    return apiClient.get('/api/v1/traffic/pools/{id}/ledger', {
      params: { path: { id }, query },
    })
  },

  async listTrafficRules(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'id' | 'scope_type'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/traffic/rules', { params: { query } })
  },

  async getTrafficRule(id: string): Promise<ApiSchemas['TrafficRule']> {
    return apiClient.get('/api/v1/traffic/rules/{id}', { params: { path: { id } } })
  },

  async createTrafficRule(
    body: ApiSchemas['CreateTrafficRuleRequest'],
    confirmationToken?: string,
  ): Promise<ApiSchemas['TrafficRule']> {
    return apiClient.post('/api/v1/traffic/rules', {
      body,
      confirmationToken,
    })
  },

  async updateTrafficRule(
    id: string,
    body: ApiSchemas['CreateTrafficRuleRequest'],
    confirmationToken?: string,
  ): Promise<ApiSchemas['TrafficRule']> {
    return apiClient.patch('/api/v1/traffic/rules/{id}', {
      params: { path: { id } },
      body,
      confirmationToken,
    })
  },

  async deleteTrafficRule(id: string): Promise<{ deleted?: boolean }> {
    return apiClient.delete('/api/v1/traffic/rules/{id}', {
      params: { path: { id } },
    })
  },

  async listBreakerLocks(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'locked_at'
    sort_dir?: 'asc' | 'desc'
    status?: ApiSchemas['BreakerLock']['status']
  }) {
    return apiClient.get('/api/v1/traffic/breaker-locks', { params: { query } })
  },

  async getBreakerLock(id: string): Promise<ApiSchemas['BreakerLock']> {
    return apiClient.get('/api/v1/traffic/breaker-locks/{id}', { params: { path: { id } } })
  },

  async releaseBreakerLock(
    id: string,
    confirmationToken?: string,
  ): Promise<ApiSchemas['BreakerLock']> {
    return apiClient.post('/api/v1/traffic/breaker-locks/{id}/release', {
      params: { path: { id } },
      confirmationToken,
    })
  },

  async issueControlledStart(
    id: string,
    confirmationToken: string,
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/traffic/breaker-locks/{id}/controlled-start', {
      params: { path: { id } },
      confirmationToken,
    })
  },

  async listDestructionCountdowns(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'execute_after' | 'created_at'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/destruction-countdowns', { params: { query } })
  },

  async getDestructionCountdown(id: string): Promise<ApiSchemas['DestructionCountdown']> {
    return apiClient.get('/api/v1/destruction-countdowns/{id}', { params: { path: { id } } })
  },

  async cancelDestructionCountdown(
    id: string,
    confirmationToken?: string,
  ): Promise<ApiSchemas['DestructionCountdown']> {
    return apiClient.post('/api/v1/destruction-countdowns/{id}/cancel', {
      params: { path: { id } },
      confirmationToken,
    })
  },

  async extendDestructionCountdown(
    id: string,
    body: ApiSchemas['ExtendCountdownRequest'],
    confirmationToken?: string,
  ): Promise<ApiSchemas['DestructionCountdown']> {
    return apiClient.post('/api/v1/destruction-countdowns/{id}/extend', {
      params: { path: { id } },
      body,
      confirmationToken,
    })
  },

  async executeInstanceDestroy(
    id: string,
    body: ApiSchemas['InstanceActionRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/instances/{id}/actions', {
      params: { path: { id } },
      body,
      confirmationToken,
    })
  },

  async listNotificationChannels(query?: { limit?: number }) {
    return apiClient.get('/api/v1/notifications/channels', { params: { query } })
  },

  async listMaintenanceLocks(query?: { limit?: number }) {
    return apiClient.get('/api/v1/maintenance-locks', { params: { query } })
  },

  async getReconciliationState(): Promise<ApiSchemas['ReconciliationState']> {
    return apiClient.get('/api/v1/system/reconciliation')
  },
}