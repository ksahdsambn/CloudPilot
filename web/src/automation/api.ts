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

export async function ensureRecentReauth(actionLabel: string): Promise<boolean> {
  if (isReauthenticated()) {
    return true
  }
  return openReauthModal(actionLabel)
}

export const automationApi = {
  // --- Instances (for target pickers & preflight) ---
  async listInstances(query?: { limit?: number; cursor?: string; q?: string }) {
    return apiClient.get('/api/v1/instances', {
      params: { query: { limit: 100, ...query } },
    })
  },

  // --- Schedules ---
  async listSchedules(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at' | 'name'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/schedules', { params: { query } })
  },

  async getSchedule(id: string): Promise<ApiSchemas['ScheduleRule']> {
    return apiClient.get('/api/v1/schedules/{id}', { params: { path: { id } } })
  },

  async createSchedule(
    body: ApiSchemas['CreateScheduleRequest'],
    confirmationToken?: string,
  ): Promise<ApiSchemas['ScheduleRule']> {
    return apiClient.post('/api/v1/schedules', {
      body,
      confirmationToken,
    })
  },

  async updateSchedule(
    id: string,
    body: ApiSchemas['CreateScheduleRequest'],
    confirmationToken?: string,
  ): Promise<ApiSchemas['ScheduleRule']> {
    return apiClient.patch('/api/v1/schedules/{id}', {
      params: { path: { id } },
      body,
      confirmationToken,
    })
  },

  async deleteSchedule(id: string) {
    return apiClient.delete('/api/v1/schedules/{id}', { params: { path: { id } } })
  },

  async previewSchedule(
    body: ApiSchemas['CreateScheduleRequest'],
  ): Promise<ApiSchemas['SchedulePreviewResponse']> {
    return apiClient.post('/api/v1/schedules/preview', { body })
  },

  async pauseSchedule(id: string): Promise<ApiSchemas['ScheduleRule']> {
    return apiClient.post('/api/v1/schedules/{id}/pause', { params: { path: { id } } })
  },

  async resumeSchedule(id: string): Promise<ApiSchemas['ScheduleRule']> {
    return apiClient.post('/api/v1/schedules/{id}/resume', { params: { path: { id } } })
  },

  async runScheduleNow(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/schedules/{id}/run-now', { params: { path: { id } } })
  },

  async extendSchedule(
    id: string,
    body: ApiSchemas['ExtendCountdownRequest'],
  ): Promise<ApiSchemas['ScheduleRule']> {
    return apiClient.post('/api/v1/schedules/{id}/extend', {
      params: { path: { id } },
      body,
    })
  },

  // --- Snapshot Policies ---
  async listSnapshotPolicies(query?: { limit?: number; cursor?: string }) {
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

  async deleteSnapshotPolicy(id: string, confirmationToken?: string) {
    return apiClient.delete('/api/v1/snapshot-policies/{id}', {
      params: { path: { id } },
      confirmationToken,
    })
  },

  async runSnapshotNow(
    body: ApiSchemas['CreateSnapshotRequest'],
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/snapshots', { body })
  },

  // --- IP Rotation Policies ---
  async listIpRotationPolicies(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'id' | 'name'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/ip-rotation-policies', { params: { query } })
  },

  async getIpRotationPolicy(id: string): Promise<ApiSchemas['IpRotationPolicy']> {
    return apiClient.get('/api/v1/ip-rotation-policies/{id}', { params: { path: { id } } })
  },

  async createIpRotationPolicy(
    body: ApiSchemas['IpRotationPolicy'],
  ): Promise<ApiSchemas['IpRotationPolicy']> {
    return apiClient.post('/api/v1/ip-rotation-policies', { body })
  },

  async updateIpRotationPolicy(
    id: string,
    body: ApiSchemas['IpRotationPolicy'],
  ): Promise<ApiSchemas['IpRotationPolicy']> {
    return apiClient.patch('/api/v1/ip-rotation-policies/{id}', {
      params: { path: { id } },
      body,
    })
  },

  async deleteIpRotationPolicy(id: string) {
    return apiClient.delete('/api/v1/ip-rotation-policies/{id}', { params: { path: { id } } })
  },

  async rotateInstanceIpNow(
    instanceId: string,
    expectedGeneration?: number | null,
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/instances/{id}/actions', {
      params: { path: { id: instanceId } },
      body: {
        action: 'rotate_ip',
        expected_generation: expectedGeneration ?? null,
        snapshot_before_destroy: false,
        cleanup_dns: true,
        cleanup_static_ip: false,
        reason: '自动化控制台手动触发换 IP',
      },
    })
  },

  // --- Maintenance & Manual Stop Locks ---
  async listMaintenanceLocks(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/maintenance-locks', { params: { query } })
  },

  async createMaintenanceLock(
    body: ApiSchemas['CreateMaintenanceLockRequest'],
  ): Promise<ApiSchemas['MaintenanceLock']> {
    return apiClient.post('/api/v1/maintenance-locks', { body })
  },

  async releaseMaintenanceLock(id: string): Promise<ApiSchemas['MaintenanceLock']> {
    return apiClient.post('/api/v1/maintenance-locks/{id}/release', { params: { path: { id } } })
  },

  // --- Persistent Jobs & Batches ---
  async listJobs(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at' | 'updated_at' | 'status'
    sort_dir?: 'asc' | 'desc'
    status?: ApiSchemas['JobStatus']
    target_id?: string
    batch_id?: string
  }) {
    return apiClient.get('/api/v1/jobs', { params: { query } })
  },

  async getJob(id: string): Promise<ApiSchemas['JobDetail']> {
    return apiClient.get('/api/v1/jobs/{id}', { params: { path: { id } } })
  },

  async cancelJob(id: string): Promise<ApiSchemas['JobDetail']> {
    return apiClient.post('/api/v1/jobs/{id}/cancel', { params: { path: { id } } })
  },

  async retryJob(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/jobs/{id}/retry', { params: { path: { id } } })
  },

  async resolveUnknownJob(
    id: string,
    body: ApiSchemas['ResolveUnknownJobRequest'],
  ): Promise<ApiSchemas['JobDetail']> {
    return apiClient.post('/api/v1/jobs/{id}/resolve-unknown', {
      params: { path: { id } },
      body,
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

  async cancelBatchPending(id: string) {
    return apiClient.post('/api/v1/batches/{id}/cancel-pending', { params: { path: { id } } })
  },

  async retryBatchFailed(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/batches/{id}/retry-failed', { params: { path: { id } } })
  },

  async getMaintenanceStatus(): Promise<ApiSchemas['MaintenanceStatus']> {
    return apiClient.get('/api/v1/system/maintenance')
  },
}
