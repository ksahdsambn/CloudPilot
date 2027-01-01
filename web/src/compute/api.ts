import { apiClient, computeParamsDigest, type ApiSchemas } from '@/api/client'
import { isReauthenticated, openReauthModal } from '@/shell/authStore'

export async function acquireComputeConfirmationToken(opts: {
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
  const params_digest = await computeParamsDigest(opts.params)
  const res = await apiClient.post('/api/v1/auth/confirmations', {
    body: {
      action: opts.action,
      resources: opts.resources,
      params_digest,
    },
  })
  return res.confirmation_token
}

export const computeApi = {
  // --- Catalogs & Context ---
  async listBundles(query?: {
    account_id?: string
    region?: string
    platform?: 'linux' | 'windows'
  }): Promise<ApiSchemas['BundleCatalogItem'][]> {
    return apiClient.get('/api/v1/catalog/bundles', { params: { query } })
  },

  async listBlueprints(query?: {
    platform?: 'linux' | 'windows'
  }): Promise<ApiSchemas['BlueprintCatalogItem'][]> {
    return apiClient.get('/api/v1/catalog/blueprints', { params: { query } })
  },

  async listAccounts(query?: {
    limit?: number
    cursor?: string
    enabled?: boolean
  }) {
    return apiClient.get('/api/v1/accounts', { params: { query } })
  },

  async listAccountRegions(id: string): Promise<ApiSchemas['AccountRegionInfo'][]> {
    return apiClient.get('/api/v1/accounts/{id}/regions', { params: { path: { id } } })
  },

  async getMyQuotas(): Promise<ApiSchemas['UserQuota']> {
    return apiClient.get('/api/v1/me/quotas')
  },

  async listUsers(query?: { limit?: number; cursor?: string }) {
    return apiClient.get('/api/v1/users', { params: { query } })
  },

  // --- Instances ---
  async listInstances(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at' | 'alias' | 'state' | 'region' | 'traffic_used_bytes' | 'expires_at'
    sort_dir?: 'asc' | 'desc'
    account_id?: string
    region?: string
    state?: string
    ip?: string
    q?: string
    owner_user_id?: string
  }) {
    return apiClient.get('/api/v1/instances', { params: { query } })
  },

  async previewInstanceCreation(
    body: ApiSchemas['CreateInstanceRequest'],
    idempotencyKey?: string,
  ): Promise<ApiSchemas['InstancePreviewResponse']> {
    return apiClient.post('/api/v1/instances/preview', {
      body,
      idempotencyKey,
    })
  },

  async createInstances(
    body: ApiSchemas['CreateInstanceRequest'],
    idempotencyKey?: string,
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/instances', {
      body,
      idempotencyKey,
    })
  },

  async getInstance(id: string): Promise<ApiSchemas['InstanceDetail']> {
    return apiClient.get('/api/v1/instances/{id}', { params: { path: { id } } })
  },

  async updateInstance(
    id: string,
    body: ApiSchemas['UpdateInstanceRequest'],
    confirmationToken?: string,
  ): Promise<ApiSchemas['InstanceDetail']> {
    return apiClient.patch('/api/v1/instances/{id}', {
      params: { path: { id } },
      body,
      confirmationToken,
    })
  },

  async executeInstanceAction(
    id: string,
    body: ApiSchemas['InstanceActionRequest'],
    opts?: { confirmationToken?: string; idempotencyKey?: string },
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/instances/{id}/actions', {
      params: { path: { id } },
      body,
      confirmationToken: opts?.confirmationToken,
      idempotencyKey: opts?.idempotencyKey,
    })
  },

  async getInstanceAccess(id: string): Promise<ApiSchemas['InstanceAccessDetails']> {
    return apiClient.get('/api/v1/instances/{id}/access', { params: { path: { id } } })
  },

  async revealInstanceRdpPassword(
    id: string,
    body: ApiSchemas['RevealRdpPasswordRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['RevealRdpPasswordResponse']> {
    return apiClient.post('/api/v1/instances/{id}/access/reveal-rdp', {
      params: { path: { id } },
      body,
      confirmationToken,
    })
  },

  async getInstanceIpHistory(
    id: string,
    query?: {
      limit?: number
      cursor?: string
      sort_by?: 'started_at'
      sort_dir?: 'asc' | 'desc'
    },
  ) {
    return apiClient.get('/api/v1/instances/{id}/ip-history', {
      params: { path: { id }, query },
    })
  },

  async getInstanceFirewall(id: string): Promise<ApiSchemas['InstanceFirewallState']> {
    return apiClient.get('/api/v1/instances/{id}/firewall', { params: { path: { id } } })
  },

  async updateInstanceFirewall(
    id: string,
    body: ApiSchemas['UpdateFirewallRequest'],
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.put('/api/v1/instances/{id}/firewall', {
      params: { path: { id } },
      body,
    })
  },

  // --- Batches ---
  async previewBatch(body: ApiSchemas['BatchRequest']): Promise<ApiSchemas['BatchPreviewResponse']> {
    return apiClient.post('/api/v1/batches/preview', { body })
  },

  async createBatch(
    body: ApiSchemas['BatchRequest'],
    opts?: { confirmationToken?: string; idempotencyKey?: string },
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/batches', {
      body,
      confirmationToken: opts?.confirmationToken,
      idempotencyKey: opts?.idempotencyKey,
    })
  },

  async listBatches(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at' | 'action'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/batches', { params: { query } })
  },

  async getBatch(id: string): Promise<ApiSchemas['BatchDetail']> {
    return apiClient.get('/api/v1/batches/{id}', { params: { path: { id } } })
  },

  async cancelBatchPending(id: string): Promise<ApiSchemas['BatchDetail']> {
    return apiClient.post('/api/v1/batches/{id}/cancel-pending', {
      params: { path: { id } },
    })
  },

  async retryBatchFailed(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/batches/{id}/retry-failed', {
      params: { path: { id } },
    })
  },

  async exportBatchResults(
    id: string,
    format: 'json' | 'csv' = 'json',
  ): Promise<ApiSchemas['BatchDetail'] | string> {
    return apiClient.get('/api/v1/batches/{id}/export', {
      params: { path: { id }, query: { format } },
    }) as Promise<ApiSchemas['BatchDetail'] | string>
  },

  // --- Launch Templates ---
  async listTemplates(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at' | 'name'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/templates', { params: { query } })
  },

  async createTemplate(body: ApiSchemas['CreateTemplateRequest']): Promise<ApiSchemas['LaunchTemplate']> {
    return apiClient.post('/api/v1/templates', { body })
  },

  async getTemplate(id: string): Promise<ApiSchemas['LaunchTemplate']> {
    return apiClient.get('/api/v1/templates/{id}', { params: { path: { id } } })
  },

  async updateTemplate(
    id: string,
    body: ApiSchemas['CreateTemplateRequest'],
  ): Promise<ApiSchemas['LaunchTemplate']> {
    return apiClient.patch('/api/v1/templates/{id}', {
      params: { path: { id } },
      body,
    })
  },

  async deleteTemplate(id: string) {
    return apiClient.delete('/api/v1/templates/{id}', { params: { path: { id } } })
  },

  async cloneTemplate(id: string): Promise<ApiSchemas['LaunchTemplate']> {
    return apiClient.post('/api/v1/templates/{id}/clone', { params: { path: { id } } })
  },

  // --- SSH Keys ---
  async listSshKeys(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at' | 'name' | 'region'
    sort_dir?: 'asc' | 'desc'
    region?: string
  }) {
    return apiClient.get('/api/v1/ssh-keys', { params: { query } })
  },

  async createSshKey(body: ApiSchemas['CreateSshKeyRequest']): Promise<ApiSchemas['SshKeyItem']> {
    return apiClient.post('/api/v1/ssh-keys', { body })
  },

  async getSshKey(id: string): Promise<ApiSchemas['SshKeyItem']> {
    return apiClient.get('/api/v1/ssh-keys/{id}', { params: { path: { id } } })
  },

  async updateSshKey(
    id: string,
    body: ApiSchemas['UpdateSshKeyRequest'],
  ): Promise<ApiSchemas['SshKeyItem']> {
    return apiClient.patch('/api/v1/ssh-keys/{id}', {
      params: { path: { id } },
      body,
    })
  },

  async deleteSshKey(id: string) {
    return apiClient.delete('/api/v1/ssh-keys/{id}', { params: { path: { id } } })
  },

  async downloadSshPrivateKey(id: string): Promise<string> {
    const res = await apiClient.post('/api/v1/ssh-keys/{id}/download-private', {
      params: { path: { id } },
      headers: { Accept: 'application/x-pem-file, text/plain, application/json' },
    })
    return typeof res === 'string' ? res : String(res ?? '')
  },

  // --- Firewall Templates ---
  async listFirewallTemplates(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at' | 'name'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/firewall-templates', { params: { query } })
  },

  async createFirewallTemplate(
    body: ApiSchemas['CreateFirewallTemplateRequest'],
  ): Promise<ApiSchemas['FirewallTemplate']> {
    return apiClient.post('/api/v1/firewall-templates', { body })
  },

  async updateFirewallTemplate(
    id: string,
    body: ApiSchemas['CreateFirewallTemplateRequest'],
  ): Promise<ApiSchemas['FirewallTemplate']> {
    return apiClient.patch('/api/v1/firewall-templates/{id}', {
      params: { path: { id } },
      body,
    })
  },

  async deleteFirewallTemplate(id: string) {
    return apiClient.delete('/api/v1/firewall-templates/{id}', { params: { path: { id } } })
  },

  // --- Snapshots & Snapshot Policies ---
  async listSnapshots(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at' | 'name' | 'size_gb'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/snapshots', { params: { query } })
  },

  async createSnapshot(body: ApiSchemas['CreateSnapshotRequest']): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/snapshots', { body })
  },

  async getSnapshot(id: string): Promise<ApiSchemas['SnapshotItem']> {
    return apiClient.get('/api/v1/snapshots/{id}', { params: { path: { id } } })
  },

  async deleteSnapshot(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.delete('/api/v1/snapshots/{id}', { params: { path: { id } } })
  },

  async restoreSnapshot(
    id: string,
    body: ApiSchemas['RestoreSnapshotRequest'],
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/snapshots/{id}/restore', {
      params: { path: { id } },
      body,
    })
  },

  async listSnapshotPolicies(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'id'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/snapshot-policies', { params: { query } })
  },

  async createSnapshotPolicy(
    body: ApiSchemas['CreateSnapshotPolicyRequest'],
  ): Promise<ApiSchemas['SnapshotPolicy']> {
    return apiClient.post('/api/v1/snapshot-policies', { body })
  },

  async updateSnapshotPolicy(
    id: string,
    body: ApiSchemas['CreateSnapshotPolicyRequest'],
  ): Promise<ApiSchemas['SnapshotPolicy']> {
    return apiClient.patch('/api/v1/snapshot-policies/{id}', {
      params: { path: { id } },
      body,
    })
  },

  async deleteSnapshotPolicy(id: string) {
    return apiClient.delete('/api/v1/snapshot-policies/{id}', { params: { path: { id } } })
  },

  // --- Static IPs ---
  async listStaticIps(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at' | 'name' | 'region'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/static-ips', { params: { query } })
  },

  async allocateStaticIp(
    body: ApiSchemas['CreateStaticIpRequest'],
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/static-ips', { body })
  },

  async getStaticIp(id: string): Promise<ApiSchemas['StaticIpItem']> {
    return apiClient.get('/api/v1/static-ips/{id}', { params: { path: { id } } })
  },

  async releaseStaticIp(id: string, confirmationToken?: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.delete('/api/v1/static-ips/{id}', { params: { path: { id } }, confirmationToken })
  },

  async attachStaticIp(
    id: string,
    target_instance_id: string,
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/static-ips/{id}/attach', {
      params: { path: { id } },
      body: { target_instance_id },
    })
  },

  async detachStaticIp(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/static-ips/{id}/detach', {
      params: { path: { id } },
    })
  },

  async migrateStaticIp(
    id: string,
    target_instance_id: string,
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/static-ips/{id}/migrate', {
      params: { path: { id } },
      body: { target_instance_id },
    })
  },

  // --- Disks ---
  async listDisks(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'id' | 'name' | 'size_gb'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/disks', { params: { query } })
  },

  async attachDisk(id: string, target_instance_id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/disks/{id}/attach', {
      params: { path: { id } },
      body: { target_instance_id },
    })
  },

  async detachDisk(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/disks/{id}/detach', {
      params: { path: { id } },
    })
  },

  async deleteDisk(id: string, confirmationToken: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.delete('/api/v1/disks/{id}', {
      params: { path: { id } },
      confirmationToken,
    })
  },

  // --- Cross-module Context (Traffic / Countdowns / Schedules / DNS / Jobs) ---
  async getInstanceTraffic(id: string): Promise<ApiSchemas['InstanceTrafficSummary']> {
    return apiClient.get('/api/v1/traffic/instances/{id}', { params: { path: { id } } })
  },

  async refreshInstanceTraffic(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/traffic/instances/{id}/refresh', {
      params: { path: { id } },
    })
  },

  async listTrafficRules(query?: { limit?: number; cursor?: string }) {
    return apiClient.get('/api/v1/traffic/rules', { params: { query } })
  },

  async listBreakerLocks(query?: {
    limit?: number
    cursor?: string
    status?: 'clear' | 'active' | 're_stopping' | 'controlled_start_pending' | 'controlled_start_monitoring' | 'released'
  }) {
    return apiClient.get('/api/v1/traffic/breaker-locks', { params: { query } })
  },

  async listDestructionCountdowns(query?: { limit?: number; cursor?: string }) {
    return apiClient.get('/api/v1/destruction-countdowns', { params: { query } })
  },

  async extendDestructionCountdown(
    id: string,
    body: ApiSchemas['ExtendCountdownRequest'],
  ): Promise<ApiSchemas['DestructionCountdown']> {
    return apiClient.post('/api/v1/destruction-countdowns/{id}/extend', {
      params: { path: { id } },
      body,
    })
  },

  async cancelDestructionCountdown(id: string): Promise<ApiSchemas['DestructionCountdown']> {
    return apiClient.post('/api/v1/destruction-countdowns/{id}/cancel', {
      params: { path: { id } },
    })
  },

  async listSchedules(query?: { limit?: number; cursor?: string }) {
    return apiClient.get('/api/v1/schedules', { params: { query } })
  },

  async listDnsBindings(query?: { limit?: number; cursor?: string }) {
    return apiClient.get('/api/v1/dns/bindings', { params: { query } })
  },

  async getJob(id: string): Promise<ApiSchemas['JobDetail']> {
    return apiClient.get('/api/v1/jobs/{id}', { params: { path: { id } } })
  },
}
