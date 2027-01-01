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

export const accessApi = {
  // --- Bootstrap & Auth ---
  async getBootstrapStatus(): Promise<ApiSchemas['BootstrapStatus']> {
    return apiClient.get('/api/v1/auth/bootstrap/status')
  },

  async bootstrapAdmin(body: ApiSchemas['BootstrapRequest']): Promise<ApiSchemas['BootstrapResponse']> {
    return apiClient.post('/api/v1/auth/bootstrap', { body })
  },

  async login(body: ApiSchemas['LoginRequest']): Promise<ApiSchemas['LoginResponse']> {
    return apiClient.post('/api/v1/auth/login', { body })
  },

  async verifyMfaLogin(body: ApiSchemas['MfaVerifyRequest']): Promise<ApiSchemas['LoginResponse']> {
    return apiClient.post('/api/v1/auth/mfa/verify', { body })
  },

  async passkeyLoginOptions(): Promise<ApiSchemas['PasskeyOptionsResponse']> {
    return apiClient.post('/api/v1/auth/passkey/login/options')
  },

  async passkeyLoginVerify(body: ApiSchemas['PasskeyVerifyRequest']): Promise<ApiSchemas['LoginResponse']> {
    return apiClient.post('/api/v1/auth/passkey/login/verify', { body })
  },

  async requestPasswordReset(body: ApiSchemas['PasswordResetRequest']) {
    return apiClient.post('/api/v1/auth/password/reset-request', { body })
  },

  async confirmPasswordReset(body: ApiSchemas['PasswordResetConfirm']) {
    return apiClient.post('/api/v1/auth/password/reset-confirm', { body })
  },

  // --- MFA & Sessions ---
  async setupTotp(): Promise<ApiSchemas['TotpSetupResponse']> {
    return apiClient.post('/api/v1/auth/mfa/totp/setup')
  },

  async confirmTotp(body: ApiSchemas['TotpConfirmRequest']) {
    return apiClient.post('/api/v1/auth/mfa/totp/confirm', { body })
  },

  async disableTotp() {
    return apiClient.delete('/api/v1/auth/mfa/totp')
  },

  async regenerateRecoveryCodes(): Promise<ApiSchemas['RecoveryCodesResponse']> {
    return apiClient.post('/api/v1/auth/mfa/recovery-codes/regenerate')
  },

  async listPasskeys(): Promise<ApiSchemas['PasskeyItem'][]> {
    return apiClient.get('/api/v1/auth/passkeys')
  },

  async passkeyRegisterOptions(): Promise<ApiSchemas['PasskeyOptionsResponse']> {
    return apiClient.post('/api/v1/auth/passkeys/register/options')
  },

  async passkeyRegisterVerify(body: ApiSchemas['PasskeyVerifyRequest']): Promise<ApiSchemas['PasskeyItem']> {
    return apiClient.post('/api/v1/auth/passkeys/register/verify', { body })
  },

  async deletePasskey(id: string) {
    return apiClient.delete('/api/v1/auth/passkeys/{id}', { params: { path: { id } } })
  },

  async listSessions(): Promise<ApiSchemas['SessionItem'][]> {
    return apiClient.get('/api/v1/auth/sessions')
  },

  async revokeSession(id: string) {
    return apiClient.delete('/api/v1/auth/sessions/{id}', { params: { path: { id } } })
  },

  async revokeAllOtherSessions() {
    return apiClient.post('/api/v1/auth/sessions/revoke-all')
  },

  // --- Users & Invitations ---
  async listUsers(query?: {
    limit?: number
    cursor?: string
    role?: ApiSchemas['UserRole']
    disabled?: boolean
  }) {
    return apiClient.get('/api/v1/users', { params: { query } })
  },

  async createUser(body: ApiSchemas['CreateUserRequest']): Promise<ApiSchemas['UserProfile']> {
    return apiClient.post('/api/v1/users', { body })
  },

  async getUser(id: string): Promise<ApiSchemas['UserProfile']> {
    return apiClient.get('/api/v1/users/{id}', { params: { path: { id } } })
  },

  async updateUser(
    id: string,
    body: ApiSchemas['UpdateUserRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['UserProfile']> {
    return apiClient.patch('/api/v1/users/{id}', {
      params: { path: { id } },
      body,
      confirmationToken,
    })
  },

  async disableUser(id: string, confirmationToken: string): Promise<ApiSchemas['UserProfile']> {
    return apiClient.post('/api/v1/users/{id}/disable', {
      params: { path: { id } },
      confirmationToken,
    })
  },

  async enableUser(id: string): Promise<ApiSchemas['UserProfile']> {
    return apiClient.post('/api/v1/users/{id}/enable', { params: { path: { id } } })
  },

  async forceLogoutUser(id: string) {
    return apiClient.post('/api/v1/users/{id}/force-logout', { params: { path: { id } } })
  },

  async adminResetUserPassword(id: string) {
    return apiClient.post('/api/v1/users/{id}/password-reset', { params: { path: { id } } })
  },

  async listInvitations(query?: { limit?: number; cursor?: string }) {
    return apiClient.get('/api/v1/invitations', { params: { query } })
  },

  async createInvitation(body: ApiSchemas['CreateInvitationRequest']): Promise<ApiSchemas['CreateInvitationResponse']> {
    return apiClient.post('/api/v1/invitations', { body })
  },

  async revokeInvitation(id: string): Promise<ApiSchemas['InvitationItem']> {
    return apiClient.post('/api/v1/invitations/{id}/revoke', { params: { path: { id } } })
  },

  async acceptInvitation(body: ApiSchemas['AcceptInvitationRequest']): Promise<ApiSchemas['UserProfile']> {
    return apiClient.post('/api/v1/invitations/accept', { body })
  },

  // --- Quotas ---
  async getMyQuotas(): Promise<ApiSchemas['UserQuota']> {
    return apiClient.get('/api/v1/me/quotas')
  },

  async getUserQuotas(id: string): Promise<ApiSchemas['UserQuota']> {
    return apiClient.get('/api/v1/users/{id}/quotas', { params: { path: { id } } })
  },

  async updateUserQuotas(
    id: string,
    body: ApiSchemas['UpdateUserQuotaRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['UserQuota']> {
    return apiClient.put('/api/v1/users/{id}/quotas', {
      params: { path: { id } },
      body,
      confirmationToken,
    })
  },

  // --- Cloud Accounts, Credentials, Permissions, Grants, Regions, Sync ---
  async listAccounts(query?: { limit?: number; cursor?: string; group_name?: string }) {
    return apiClient.get('/api/v1/accounts', { params: { query } })
  },

  async createAccount(
    body: ApiSchemas['CreateAccountRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['CloudAccount']> {
    return apiClient.post('/api/v1/accounts', { body, confirmationToken })
  },

  async getAccount(id: string): Promise<ApiSchemas['CloudAccount']> {
    return apiClient.get('/api/v1/accounts/{id}', { params: { path: { id } } })
  },

  async updateAccount(id: string, body: ApiSchemas['UpdateAccountRequest']): Promise<ApiSchemas['CloudAccount']> {
    return apiClient.patch('/api/v1/accounts/{id}', { params: { path: { id } }, body })
  },

  async deleteAccount(id: string, confirmationToken: string) {
    return apiClient.delete('/api/v1/accounts/{id}', {
      params: { path: { id } },
      confirmationToken,
    })
  },

  async listAccountCredentials(id: string): Promise<ApiSchemas['AccountCredentialItem'][]> {
    return apiClient.get('/api/v1/accounts/{id}/credentials', { params: { path: { id } } })
  },

  async addAccountCredential(
    id: string,
    body: ApiSchemas['CredentialPayload'],
    confirmationToken: string,
  ): Promise<ApiSchemas['AccountCredentialItem']> {
    return apiClient.post('/api/v1/accounts/{id}/credentials', {
      params: { path: { id } },
      body,
      confirmationToken,
    })
  },

  async rotateAccountCredential(
    id: string,
    cred_id: string,
    body: ApiSchemas['CredentialPayload'],
    confirmationToken: string,
  ): Promise<ApiSchemas['AccountCredentialItem']> {
    return apiClient.post('/api/v1/accounts/{id}/credentials/{cred_id}/rotate', {
      params: { path: { id, cred_id } },
      body,
      confirmationToken,
    })
  },

  async disableAccountCredential(
    id: string,
    cred_id: string,
    confirmationToken: string,
  ): Promise<ApiSchemas['AccountCredentialItem']> {
    return apiClient.post('/api/v1/accounts/{id}/credentials/{cred_id}/disable', {
      params: { path: { id, cred_id } },
      confirmationToken,
    })
  },

  async deleteAccountCredential(id: string, cred_id: string, confirmationToken: string) {
    return apiClient.delete('/api/v1/accounts/{id}/credentials/{cred_id}', {
      params: { path: { id, cred_id } },
      confirmationToken,
    })
  },

  async testAccountCredential(id: string, cred_id: string): Promise<ApiSchemas['CredentialTestResult']> {
    return apiClient.post('/api/v1/accounts/{id}/credentials/{cred_id}/test', {
      params: { path: { id, cred_id } },
    })
  },

  async getAccountPermissions(id: string): Promise<ApiSchemas['AccountPermissionsSummary']> {
    return apiClient.get('/api/v1/accounts/{id}/permissions', { params: { path: { id } } })
  },

  async listAccountGrants(id: string): Promise<ApiSchemas['AccountGrant'][]> {
    return apiClient.get('/api/v1/accounts/{id}/grants', { params: { path: { id } } })
  },

  async putAccountGrant(
    id: string,
    user_id: string,
    body: ApiSchemas['PutAccountGrantRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['AccountGrant']> {
    return apiClient.put('/api/v1/accounts/{id}/grants/{user_id}', {
      params: { path: { id, user_id } },
      body,
      confirmationToken,
    })
  },

  async revokeAccountGrant(id: string, user_id: string, confirmationToken: string) {
    return apiClient.delete('/api/v1/accounts/{id}/grants/{user_id}', {
      params: { path: { id, user_id } },
      confirmationToken,
    })
  },

  async listAccountRegions(id: string): Promise<ApiSchemas['AccountRegionInfo'][]> {
    return apiClient.get('/api/v1/accounts/{id}/regions', { params: { path: { id } } })
  },

  async getAccountSyncStatus(id: string): Promise<ApiSchemas['AccountSyncStatus']> {
    return apiClient.get('/api/v1/accounts/{id}/sync-status', { params: { path: { id } } })
  },

  async syncAccount(id: string, body: ApiSchemas['AccountSyncRequest']): Promise<ApiSchemas['AsyncAccepted']> {
    return apiClient.post('/api/v1/accounts/{id}/sync', { params: { path: { id } }, body })
  },

  // --- Unassigned Resources ---
  async listUnassignedResources(query?: { account_id?: string; region?: string; limit?: number; cursor?: string }) {
    return apiClient.get('/api/v1/unassigned-resources', { params: { query } })
  },

  async claimUnassignedResource(
    id: string,
    body: ApiSchemas['ClaimUnassignedRequest'],
  ): Promise<ApiSchemas['InstanceSummary']> {
    return apiClient.post('/api/v1/unassigned-resources/{id}/claim', { params: { path: { id } }, body })
  },

  // --- Ownership Transfers ---
  async previewOwnershipTransfer(
    body: ApiSchemas['OwnershipTransferPreviewRequest'],
  ): Promise<ApiSchemas['OwnershipTransferPreviewResponse']> {
    return apiClient.post('/api/v1/ownership-transfers/preview', { body })
  },

  async executeOwnershipTransfer(
    body: ApiSchemas['OwnershipTransferRequest'],
    confirmationToken: string,
  ): Promise<ApiSchemas['OwnershipTransferResponse']> {
    return apiClient.post('/api/v1/ownership-transfers', { body, confirmationToken })
  },

  // --- Supporting Catalog / Instances / Search ---
  async listInstances(query?: { limit?: number; owner_user_id?: string }) {
    return apiClient.get('/api/v1/instances', { params: { query } })
  },

  async listBundles(): Promise<ApiSchemas['BundleCatalogItem'][]> {
    return apiClient.get('/api/v1/catalog/bundles')
  },

  async listBlueprints(): Promise<ApiSchemas['BlueprintCatalogItem'][]> {
    return apiClient.get('/api/v1/catalog/blueprints')
  },

  async globalSearch(q: string, limit = 8): Promise<ApiSchemas['SearchResponse']> {
    return apiClient.get('/api/v1/search', { params: { query: { q, limit } } })
  },
}
