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
  if (isReauthenticated()) return true
  return openReauthModal(actionLabel)
}

export const consoleApi = {
  // --- Overview & Search ---
  async getOverview(scope?: 'global' | 'personal'): Promise<ApiSchemas['OverviewResponse']> {
    return apiClient.get('/api/v1/overview', {
      params: scope ? { query: { scope } } : undefined,
    })
  },

  async cancelCountdown(id: string) {
    return apiClient.post('/api/v1/destruction-countdowns/{id}/cancel', {
      params: { path: { id } },
    })
  },

  async globalSearch(q: string, limit = 20): Promise<ApiSchemas['SearchResponse']> {
    return apiClient.get('/api/v1/search', {
      params: { query: { q, limit } },
    })
  },

  // --- Cost, Credits, Budgets ---
  async getCostSummary(query?: {
    account_id?: string
    region?: string
    period?: string
  }): Promise<ApiSchemas['CostSummaryResponse']> {
    return apiClient.get('/api/v1/cost/summary', { params: { query } })
  },

  async refreshCost(): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/cost/refresh')
  },

  async getCredits(): Promise<ApiSchemas['CreditsResponse']> {
    return apiClient.get('/api/v1/cost/credits')
  },

  async listBudgets(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'name'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/cost/budgets', { params: { query } })
  },

  async createBudget(body: ApiSchemas['CreateBudgetRequest']): Promise<ApiSchemas['CostBudget']> {
    return apiClient.post('/api/v1/cost/budgets', { body })
  },

  async updateBudget(
    id: string,
    body: ApiSchemas['CreateBudgetRequest'],
  ): Promise<ApiSchemas['CostBudget']> {
    return apiClient.patch('/api/v1/cost/budgets/{id}', {
      params: { path: { id } },
      body,
    })
  },

  async deleteBudget(id: string) {
    return apiClient.delete('/api/v1/cost/budgets/{id}', {
      params: { path: { id } },
    })
  },

  // --- Logs & Exports ---
  async listAuditLogs(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'occurred_at'
    sort_dir?: 'asc' | 'desc'
    action?: string
    resource_id?: string
    request_id?: string
    result?: string
    start?: string
    end?: string
  }) {
    return apiClient.get('/api/v1/logs/audit', { params: { query } })
  },

  async listCloudApiLogs(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'occurred_at'
    sort_dir?: 'asc' | 'desc'
    account_id?: string
    throttled?: boolean
  }) {
    return apiClient.get('/api/v1/logs/cloud-api', { params: { query } })
  },

  async listLoginLogs(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'occurred_at'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/logs/logins', { params: { query } })
  },

  async listSystemLogs(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'occurred_at'
    sort_dir?: 'asc' | 'desc'
    level?: 'info' | 'warn' | 'error'
  }) {
    return apiClient.get('/api/v1/logs/system', { params: { query } })
  },

  async createLogExport(
    body: ApiSchemas['CreateLogExportRequest'],
  ): Promise<ApiSchemas['LogExportJob']> {
    return apiClient.post('/api/v1/logs/exports', { body })
  },

  async getLogExport(id: string): Promise<ApiSchemas['LogExportJob']> {
    return apiClient.get('/api/v1/logs/exports/{id}', {
      params: { path: { id } },
    })
  },

  // --- Profile, Preferences & Password ---
  async getMe(): Promise<ApiSchemas['UserProfile']> {
    return apiClient.get('/api/v1/auth/me')
  },

  async updatePreferences(
    body: ApiSchemas['UserPreferencesPatch'],
  ): Promise<ApiSchemas['UserProfile']> {
    return apiClient.patch('/api/v1/auth/me/preferences', { body })
  },

  async changePassword(body: ApiSchemas['ChangePasswordRequest']) {
    return apiClient.post('/api/v1/auth/me/password', { body })
  },

  // --- API Tokens ---
  async listApiTokens(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at' | 'name'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/api-tokens', { params: { query } })
  },

  async createApiToken(
    body: ApiSchemas['CreateApiTokenRequest'],
  ): Promise<ApiSchemas['CreateApiTokenResponse']> {
    return apiClient.post('/api/v1/api-tokens', { body })
  },

  async rotateApiToken(id: string): Promise<ApiSchemas['CreateApiTokenResponse']> {
    return apiClient.post('/api/v1/api-tokens/{id}/rotate', {
      params: { path: { id } },
    })
  },

  async revokeApiToken(id: string): Promise<ApiSchemas['ApiTokenItem']> {
    return apiClient.post('/api/v1/api-tokens/{id}/revoke', {
      params: { path: { id } },
    })
  },

  // --- Backups, Maintenance & Reconciliation ---
  async listBackups(query?: {
    limit?: number
    cursor?: string
    sort_by?: 'created_at'
    sort_dir?: 'asc' | 'desc'
  }) {
    return apiClient.get('/api/v1/system/backups', { params: { query } })
  },

  async createBackup(): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/system/backups')
  },

  async getBackupSchedule(): Promise<ApiSchemas['BackupScheduleConfig']> {
    return apiClient.get('/api/v1/system/backups/schedule')
  },

  async updateBackupSchedule(
    body: ApiSchemas['BackupScheduleConfig'],
  ): Promise<ApiSchemas['BackupScheduleConfig']> {
    return apiClient.put('/api/v1/system/backups/schedule', { body })
  },

  async verifyBackup(id: string): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/system/backups/{id}/verify', {
      params: { path: { id } },
    })
  },

  async restoreBackup(
    id: string,
    body: ApiSchemas['BackupRestoreRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/system/backups/{id}/restore', {
      params: { path: { id } },
      body,
      confirmationToken,
    })
  },

  async getMaintenanceStatus(): Promise<ApiSchemas['MaintenanceStatus']> {
    return apiClient.get('/api/v1/system/maintenance')
  },

  async setMaintenanceMode(
    body: ApiSchemas['SetMaintenanceModeRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['MaintenanceStatus']> {
    return apiClient.post('/api/v1/system/maintenance', {
      body,
      confirmationToken,
    })
  },

  async getReconciliationState(): Promise<ApiSchemas['ReconciliationState']> {
    return apiClient.get('/api/v1/system/reconciliation')
  },

  async runReconciliation(
    body: ApiSchemas['RunReconciliationRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/system/reconciliation/run', {
      body,
      confirmationToken,
    })
  },

  async resumeReconciledMutations(
    body: ApiSchemas['ResumeMutationsRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['ReconciliationState']> {
    return apiClient.post('/api/v1/system/reconciliation/resume-mutations', {
      body,
      confirmationToken,
    })
  },

  // --- System Info, Health, Metrics & Egress Allowlist ---
  async getSystemInfo(): Promise<ApiSchemas['SystemInfo']> {
    return apiClient.get('/api/v1/system/info')
  },

  async getHealthLive(): Promise<ApiSchemas['HealthStatus']> {
    return apiClient.get('/api/v1/system/health/live')
  },

  async getHealthReady(): Promise<ApiSchemas['HealthStatus']> {
    return apiClient.get('/api/v1/system/health/ready')
  },

  async getSystemMetrics(): Promise<Record<string, unknown>> {
    return apiClient.get('/api/v1/system/metrics')
  },

  async getEgressAllowlist(): Promise<ApiSchemas['EgressAllowlist']> {
    return apiClient.get('/api/v1/system/egress-allowlist')
  },

  async updateEgressAllowlist(
    body: ApiSchemas['EgressAllowlist'],
  ): Promise<ApiSchemas['EgressAllowlist']> {
    return apiClient.put('/api/v1/system/egress-allowlist', { body })
  },
}
