import { apiClient, type ApiSchemas } from '@/api/client'
import { isReauthenticated, openReauthModal } from '@/shell/authStore'
import { canonicalParamsDigest } from './helpers'

export async function acquireConfirmationToken(opts: {
  action: string
  actionLabel: string
  resources: ApiSchemas['ResourceGenerationRef'][]
  params: unknown
}): Promise<string | null> {
  if (!isReauthenticated()) {
    const ok = await openReauthModal(opts.actionLabel)
    if (!ok) {
      return null
    }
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

export const integrationsApi = {
  // --- DNS Providers ---
  async listDnsProviders(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'name' | 'kind'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/dns/providers', { params: { query } })
  },

  async getDnsProvider(id: string): Promise<ApiSchemas['DnsProvider']> {
    return apiClient.get('/api/v1/dns/providers/{id}', { params: { path: { id } } })
  },

  async createDnsProvider(
    body: ApiSchemas['CreateDnsProviderRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['DnsProvider']> {
    return apiClient.post('/api/v1/dns/providers', { body, confirmationToken })
  },

  async updateDnsProvider(
    id: string,
    body: ApiSchemas['CreateDnsProviderRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['DnsProvider']> {
    return apiClient.patch('/api/v1/dns/providers/{id}', {
      params: { path: { id } },
      body,
      confirmationToken,
    })
  },

  async deleteDnsProvider(id: string, confirmationToken: string) {
    return apiClient.delete('/api/v1/dns/providers/{id}', {
      params: { path: { id } },
      confirmationToken,
    })
  },

  async testDnsProvider(id: string) {
    return apiClient.post('/api/v1/dns/providers/{id}/test', {
      params: { path: { id } },
    })
  },

  // --- DNS Zones & Per-User Grants ---
  async listDnsZones(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'zone_name'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/dns/zones', { params: { query } })
  },

  async getDnsZone(id: string): Promise<ApiSchemas['DnsZone']> {
    return apiClient.get('/api/v1/dns/zones/{id}', { params: { path: { id } } })
  },

  async createDnsZone(body: ApiSchemas['CreateDnsZoneRequest']): Promise<ApiSchemas['DnsZone']> {
    return apiClient.post('/api/v1/dns/zones', { body })
  },

  async updateDnsZone(
    id: string,
    body: ApiSchemas['CreateDnsZoneRequest'],
  ): Promise<ApiSchemas['DnsZone']> {
    return apiClient.patch('/api/v1/dns/zones/{id}', {
      params: { path: { id } },
      body,
    })
  },

  async deleteDnsZone(id: string) {
    return apiClient.delete('/api/v1/dns/zones/{id}', { params: { path: { id } } })
  },

  async listDnsZoneGrants(zoneId: string): Promise<ApiSchemas['DnsZoneGrant'][]> {
    return apiClient.get('/api/v1/dns/zones/{id}/grants', { params: { path: { id: zoneId } } })
  },

  async putDnsZoneGrant(
    zoneId: string,
    userId: string,
    body: ApiSchemas['DnsZoneGrant'],
    confirmationToken: string,
  ): Promise<ApiSchemas['DnsZoneGrant']> {
    return apiClient.put('/api/v1/dns/zones/{id}/grants/{user_id}', {
      params: { path: { id: zoneId, user_id: userId } },
      body,
      confirmationToken,
    })
  },

  async deleteDnsZoneGrant(zoneId: string, userId: string, confirmationToken: string) {
    return apiClient.delete('/api/v1/dns/zones/{id}/grants/{user_id}', {
      params: { path: { id: zoneId, user_id: userId } },
      confirmationToken,
    })
  },

  // --- DNS Bindings, Diff, Sync & Conflict Resolution ---
  async listDnsBindings(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'fqdn' | 'last_synced_at'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/dns/bindings', { params: { query } })
  },

  async getDnsBinding(id: string): Promise<ApiSchemas['DnsBinding']> {
    return apiClient.get('/api/v1/dns/bindings/{id}', { params: { path: { id } } })
  },

  async createDnsBinding(
    body: ApiSchemas['CreateDnsBindingRequest'],
  ): Promise<ApiSchemas['DnsBinding']> {
    return apiClient.post('/api/v1/dns/bindings', { body })
  },

  async updateDnsBinding(
    id: string,
    body: ApiSchemas['CreateDnsBindingRequest'],
  ): Promise<ApiSchemas['DnsBinding']> {
    return apiClient.patch('/api/v1/dns/bindings/{id}', {
      params: { path: { id } },
      body,
    })
  },

  async deleteDnsBinding(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.delete('/api/v1/dns/bindings/{id}', { params: { path: { id } } })
  },

  async getDnsBindingDiff(id: string): Promise<ApiSchemas['DnsDiffResponse']> {
    return apiClient.get('/api/v1/dns/bindings/{id}/diff', { params: { path: { id } } })
  },

  async syncDnsBinding(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/dns/bindings/{id}/sync', { params: { path: { id } } })
  },

  async resolveDnsConflict(
    id: string,
    body: ApiSchemas['ResolveUnknownJobRequest'],
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/dns/bindings/{id}/resolve-conflict', {
      params: { path: { id } },
      body,
    })
  },

  // --- Notification Channels ---
  async listNotificationChannels(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at' | 'name'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/notifications/channels', { params: { query } })
  },

  async getNotificationChannel(id: string): Promise<ApiSchemas['NotificationChannel']> {
    return apiClient.get('/api/v1/notifications/channels/{id}', { params: { path: { id } } })
  },

  async createNotificationChannel(
    body: ApiSchemas['CreateNotificationChannelRequest'],
    confirmationToken?: string,
  ): Promise<ApiSchemas['NotificationChannel']> {
    return apiClient.post('/api/v1/notifications/channels', { body, confirmationToken })
  },

  async updateNotificationChannel(
    id: string,
    body: ApiSchemas['CreateNotificationChannelRequest'],
    confirmationToken?: string,
  ): Promise<ApiSchemas['NotificationChannel']> {
    return apiClient.patch('/api/v1/notifications/channels/{id}', {
      params: { path: { id } },
      body,
      confirmationToken,
    })
  },

  async deleteNotificationChannel(id: string, confirmationToken?: string) {
    return apiClient.delete('/api/v1/notifications/channels/{id}', {
      params: { path: { id } },
      confirmationToken,
    })
  },

  async testNotificationChannel(id: string): Promise<ApiSchemas['NotificationDelivery']> {
    return apiClient.post('/api/v1/notifications/channels/{id}/test', {
      params: { path: { id } },
    })
  },

  // --- Notification Rules ---
  async listNotificationRules(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'id'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/notifications/rules', { params: { query } })
  },

  async getNotificationRule(id: string): Promise<ApiSchemas['NotificationRule']> {
    return apiClient.get('/api/v1/notifications/rules/{id}', { params: { path: { id } } })
  },

  async createNotificationRule(
    body: ApiSchemas['NotificationRule'],
  ): Promise<ApiSchemas['NotificationRule']> {
    return apiClient.post('/api/v1/notifications/rules', { body })
  },

  async updateNotificationRule(
    id: string,
    body: ApiSchemas['NotificationRule'],
  ): Promise<ApiSchemas['NotificationRule']> {
    return apiClient.patch('/api/v1/notifications/rules/{id}', {
      params: { path: { id } },
      body,
    })
  },

  async deleteNotificationRule(id: string) {
    return apiClient.delete('/api/v1/notifications/rules/{id}', { params: { path: { id } } })
  },

  // --- Notification Digest ---
  async getDigestConfig(): Promise<ApiSchemas['NotificationDigestConfig']> {
    return apiClient.get('/api/v1/notifications/digest')
  },

  async updateDigestConfig(
    body: ApiSchemas['NotificationDigestConfig'],
  ): Promise<ApiSchemas['NotificationDigestConfig']> {
    return apiClient.put('/api/v1/notifications/digest', { body })
  },

  // --- Notification History / Alerts & Unsubscribe ---
  async listNotificationHistory(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at'
    sort_dir?: 'asc' | 'desc'
    status?: 'pending' | 'sending' | 'accepted' | 'delivered' | 'failed' | 'suppressed'
  }) {
    return apiClient.get('/api/v1/notifications/history', { params: { query } })
  },

  async getNotificationHistoryItem(id: string): Promise<ApiSchemas['NotificationDelivery']> {
    return apiClient.get('/api/v1/notifications/history/{id}', { params: { path: { id } } })
  },

  async resendNotification(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/notifications/history/{id}/resend', {
      params: { path: { id } },
    })
  },

  async unsubscribeNotification(body: ApiSchemas['UnsubscribeRequest']) {
    return apiClient.post('/api/v1/notifications/unsubscribe', { body })
  },

  // --- Supporting Read-Only Lookups ---
  async listInstances(query?: { limit?: number; owner_user_id?: string }) {
    return apiClient.get('/api/v1/instances', { params: { query } })
  },

  async listUsers(query?: { limit?: number }) {
    return apiClient.get('/api/v1/users', { params: { query } })
  },
}
