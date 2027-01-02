import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { ApiError, apiClient, type UserProfile } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import AccountsView from '../views/AccountsView.vue'
import AccountDetailView from '../views/AccountDetailView.vue'
import UnassignedResourcesView from '../views/UnassignedResourcesView.vue'
import OwnershipTransfersView from '../views/OwnershipTransfersView.vue'
import CredentialFormFields from '../components/CredentialFormFields.vue'
import {
  MOCK_ACCOUNTS,
  MOCK_CREDENTIALS,
  MOCK_INSTANCES,
  MOCK_PERMISSIONS_SUMMARY,
  MOCK_REGIONS,
  MOCK_SYNC_STATUS,
  MOCK_TRANSFER_PREVIEW,
  MOCK_UNASSIGNED,
  MOCK_USERS,
} from './fixtures'

function makeTestRouter(initialPath: string) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  void router.push(initialPath)
  return router
}

const adminUser: UserProfile = {
  ...MOCK_USERS[0]!,
  reauthenticated_until: new Date(Date.now() + 240_000).toISOString(),
}
const memberUser: UserProfile = { ...MOCK_USERS[1]! }
const readonlyUser: UserProfile = { ...MOCK_USERS[2]! }

describe('Accounts, Permissions Matrix, Unassigned & Ownership Transfers', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
  })

  it('AccountsView enforces 3-role visibility, supports both AWS auth forms, IAM JSON viewer, and cross-object search', async () => {
    const router = makeTestRouter('/accounts')
    await router.isReady()

    // Member & Readonly: cannot add accounts or see AWS Account ID column
    for (const roleUser of [memberUser, readonlyUser]) {
      setAuthenticatedUser(roleUser)
      vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
        items: MOCK_ACCOUNTS,
        pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
      } as never)

      const w = mount(AccountsView, { global: { plugins: [router] } })
      await flushPromises()
      expect(
        (w.find('[data-testid="open-add-account-btn"]').element as HTMLButtonElement).disabled,
      ).toBe(true)
      expect(w.find('[data-testid="unassigned-resources-link"]').exists()).toBe(false)
      expect(w.text()).not.toContain('123456789012')
    }

    // Super admin: sees wizard with both Access Key and AssumeRole + IAM JSON + cross-object search
    setAuthenticatedUser(adminUser)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/accounts') {
        return {
          items: MOCK_ACCOUNTS,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/search') {
        return {
          query: 'alice',
          results: [
            {
              kind: 'instance',
              id: 'inst_sg_1',
              title: 'alice-sg-edge',
              subtitle: 'ap-southeast-1',
              route: '/instances/inst_sg_1',
            },
          ],
        } as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ctok_acc_1' } as never
      }
      if (path === '/api/v1/accounts') {
        return {
          ...MOCK_ACCOUNTS[0]!,
          id: 'acc_new_sts',
          alias: 'STS跨账号生产',
        } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    const wrapper = mount(AccountsView, { global: { plugins: [router] } })
    await flushPromises()

    // Cross-object search entry
    await wrapper.find('[data-testid="cross-object-search-input"]').setValue('alice')
    await wrapper.find('[data-testid="accounts-search-bar"] form').trigger('submit')
    await flushPromises()
    expect(wrapper.find('[data-testid="search-hit-instance-inst_sg_1"]').exists()).toBe(true)

    // Open Add Account Wizard
    await wrapper.find('[data-testid="open-add-account-btn"]').trigger('click')
    expect(wrapper.find('[data-testid="access-key-fields"]').exists()).toBe(true)

    // Switch to STS AssumeRole mode and inspect IAM policy JSON
    await wrapper.find('[data-testid="cred-mode-assume-role"]').trigger('click')
    expect(wrapper.find('[data-testid="assume-role-fields"]').exists()).toBe(true)

    await wrapper.find('[data-testid="toggle-iam-policy-viewer"]').trigger('click')
    expect(wrapper.find('[data-testid="iam-policy-json-code"]').text()).toContain(
      'sts:GetCallerIdentity',
    )

    await wrapper.find('#acc-alias').setValue('STS跨账号生产')
    await wrapper.find('#new-acc-role-arn').setValue('arn:aws:iam::999888777666:role/cp-ops')
    await wrapper.find('#new-acc-external-id').setValue('cp-ext-999')
    await wrapper.find('#new-acc-ttl').setValue('1800')
    await wrapper.find('[data-testid="add-account-form"]').trigger('submit')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith('/api/v1/accounts', {
        body: expect.objectContaining({
          alias: 'STS跨账号生产',
          credential: expect.objectContaining({
            kind: 'assume_role',
            role_arn: 'arn:aws:iam::999888777666:role/cp-ops',
            external_id: 'cp-ext-999',
            session_duration_seconds: 1800,
          }),
        }),
        confirmationToken: 'ctok_acc_1',
      })
    })
    wrapper.unmount()
  })

  it('AccountDetailView renders 9-category IAM permission matrix, per-region sync retry, and hides admin tabs for member', async () => {
    const router = makeTestRouter('/accounts/acc_prod_1')
    await router.isReady()

    // Non-admin member sees only Regions & Sync Status tab
    setAuthenticatedUser(memberUser)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/accounts/{id}') return MOCK_ACCOUNTS[0] as never
      if (path === '/api/v1/accounts/{id}/regions') return MOCK_REGIONS as never
      if (path === '/api/v1/accounts/{id}/sync-status') return MOCK_SYNC_STATUS as never
      if (path === '/api/v1/accounts/{id}/credentials') return MOCK_CREDENTIALS as never
      if (path === '/api/v1/accounts/{id}/permissions') return MOCK_PERMISSIONS_SUMMARY as never
      if (path === '/api/v1/accounts/{id}/grants') return [] as never
      if (path === '/api/v1/users') {
        return {
          items: MOCK_USERS,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const mWrapper = mount(AccountDetailView, { global: { plugins: [router] } })
    await flushPromises()
    expect(mWrapper.find('[data-testid="non-admin-account-notice"]').exists()).toBe(true)
    expect(mWrapper.find('[data-testid="tab-permissions"]').exists()).toBe(false)
    expect(mWrapper.find('[data-testid="tab-credentials"]').exists()).toBe(false)

    // Super admin sees 9-category permission matrix & per-region retry
    setAuthenticatedUser(adminUser)
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
      job_id: 'job_retry_ap1',
      status: 'queued',
      status_url: '/api/v1/jobs/job_retry_ap1',
    } as never)

    const aWrapper = mount(AccountDetailView, { global: { plugins: [router] } })
    await flushPromises()

    await aWrapper.find('[data-testid="retry-region-sync-ap-northeast-1"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith('/api/v1/accounts/{id}/sync', {
      params: { path: { id: 'acc_prod_1' } },
      body: { regions: ['ap-northeast-1'], full_reconcile: false },
    })

    await aWrapper.find('[data-testid="tab-permissions"]').trigger('click')
    const matrix = aWrapper.find('[data-testid="permission-matrix"]')
    expect(matrix.exists()).toBe(true)
    for (const cat of [
      'discovery',
      'monitoring',
      'create',
      'lifecycle',
      'delete',
      'network',
      'dns',
      'billing',
      'auto_destroy_scoped',
    ]) {
      expect(matrix.find(`[data-testid="perm-cat-${cat}"]`).exists()).toBe(true)
    }
    expect(matrix.find('[data-testid="perm-status-verified"]').exists()).toBe(true)
    expect(matrix.find('[data-testid="perm-status-missing"]').exists()).toBe(true)
    expect(matrix.find('[data-testid="perm-status-unverified"]').exists()).toBe(true)
    expect(matrix.find('[data-testid="auto-destroy-capability-banner"]').text()).toContain(
      '未满足自动销毁',
    )
  })

  it('UnassignedResourcesView claims resource with protection_locked=true by default', async () => {
    const router = makeTestRouter('/accounts/unassigned')
    await router.isReady()
    setAuthenticatedUser(adminUser)

    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/unassigned-resources') {
        return {
          items: MOCK_UNASSIGNED,
          pagination: { limit: 100, has_more: false, sort_by: 'discovered_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/accounts') {
        return {
          items: MOCK_ACCOUNTS,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/users') {
        return {
          items: MOCK_USERS,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
      ...MOCK_INSTANCES[0]!,
      id: 'inst_claimed_1',
    } as never)

    const wrapper = mount(UnassignedResourcesView, { global: { plugins: [router] } })
    await flushPromises()

    await wrapper.find('[data-testid="claim-btn-un_res_1"]').trigger('click')
    const protCheckbox = wrapper.find('[data-testid="claim-protection-checkbox"]')
      .element as HTMLInputElement
    expect(protCheckbox.checked).toBe(true)

    await wrapper.find('[data-testid="claim-owner-select"]').setValue('usr_member_1')
    await wrapper.find('[data-testid="claim-resource-form"]').trigger('submit')
    await flushPromises()

    expect(postSpy).toHaveBeenCalledWith('/api/v1/unassigned-resources/{id}/claim', {
      params: { path: { id: 'un_res_1' } },
      body: expect.objectContaining({
        owner_user_id: 'usr_member_1',
        protection_locked: true,
      }),
    })
    expect(wrapper.find('[data-testid="claim-success-notice"]').exists()).toBe(true)
  })

  it('OwnershipTransfersView enforces clean_rebuild vs in_place_retain isolation verification gate', async () => {
    const router = makeTestRouter('/users/transfers')
    await router.isReady()
    setAuthenticatedUser(adminUser)
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/instances') {
        return {
          items: MOCK_INSTANCES,
          pagination: {
            limit: 50,
            next_cursor: null,
            has_more: false,
            total_count: MOCK_INSTANCES.length,
            sort_by: 'created_at',
            sort_dir: 'desc',
          },
        } as never
      }
      if (path === '/api/v1/users') {
        return {
          items: MOCK_USERS,
          pagination: {
            limit: 50,
            next_cursor: null,
            has_more: false,
            total_count: MOCK_USERS.length,
            sort_by: 'created_at',
            sort_dir: 'desc',
          },
        } as never
      }
      return [] as never
    })
    vi.spyOn(apiClient, 'post').mockImplementation(async (path, opts) => {
      if (path === '/api/v1/ownership-transfers/preview') {
        return MOCK_TRANSFER_PREVIEW as never
      }
      if (path === '/api/v1/auth/confirmations') {
        return {
          confirmation_token: 'tok_confirm_transfer_1',
          expires_at: new Date(Date.now() + 300_000).toISOString(),
        } as never
      }
      if (path === '/api/v1/ownership-transfers') {
        const body = opts?.body as { instance_ids: string[] }
        return {
          transfer_id: 'tr_test_1',
          transferred_instance_ids: body.instance_ids,
          revoked_schedule_ids: ['sch_daily_stop_1'],
          cancelled_destruction_ids: ['cd_idle_1'],
          completed_at: new Date().toISOString(),
        } as never
      }
      return {} as never
    })

    const wrapper = mount(OwnershipTransfersView, { global: { plugins: [router] } })
    await flushPromises()

    // Select instance & target user; default mode is clean_rebuild
    expect(
      (wrapper.find('[data-testid="transfer-mode-clean-rebuild"]').element as HTMLInputElement).checked,
    ).toBe(true)

    await wrapper.find('[data-testid="transfer-select-inst-inst_sg_1"]').setValue(true)
    await wrapper.find('[data-testid="transfer-target-user-select"]').setValue('usr_admin_1')

    // Switch to in_place_retain and preview
    await wrapper.find('[data-testid="transfer-mode-in-place"]').setValue(true)
    await wrapper.find('[data-testid="transfer-preview-btn"]').trigger('click')
    await flushPromises()

    expect(wrapper.find('[data-testid="transfer-preview-card"]').exists()).toBe(true)
    // Isolation gate blocks execute until all 3 checkboxes are confirmed
    expect(
      (wrapper.find('[data-testid="transfer-execute-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true)

    await wrapper.find('[data-testid="gate-access-revoked"]').setValue(true)
    await wrapper.find('[data-testid="gate-data-sanitized"]').setValue(true)
    await wrapper.find('[data-testid="gate-ledger-confirmed"]').setValue(true)

    expect(
      (wrapper.find('[data-testid="transfer-execute-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(false)

    await wrapper.find('[data-testid="transfer-execute-btn"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="transfer-completed-banner"]').exists()).toBe(true)
    })
    expect(MOCK_TRANSFER_PREVIEW.eligible).toBe(true)
    wrapper.unmount()
  })

  it('AccountsView renders card grid, CredentialFormFields secret toggle, and UnassignedResourcesView refreshes on concurrent 409 conflict', async () => {
    const router = makeTestRouter('/accounts')
    await router.isReady()
    setAuthenticatedUser(adminUser)

    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/accounts') {
        return {
          items: MOCK_ACCOUNTS,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/unassigned-resources') {
        return {
          items: MOCK_UNASSIGNED,
          pagination: { limit: 100, has_more: false, sort_by: 'discovered_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/users') {
        return {
          items: MOCK_USERS,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      return [] as never
    })

    const accWrapper = mount(AccountsView, { global: { plugins: [router] } })
    await flushPromises()
    expect(accWrapper.find('[data-testid="accounts-card-grid"]').exists()).toBe(true)
    expect(accWrapper.find('[data-testid="account-card-acc_prod_1"]').exists()).toBe(true)

    // Secret Access Key toggle works and closing wizard clears secret
    await accWrapper.find('[data-testid="open-add-account-btn"]').trigger('click')
    await accWrapper.find('#new-acc-sk').setValue('SuperSecretKey123')
    expect(accWrapper.find('#new-acc-sk').attributes('type')).toBe('password')
    await accWrapper.find('[data-testid="new-acc-sk-toggle"]').trigger('click')
    expect(accWrapper.find('#new-acc-sk').attributes('type')).toBe('text')
    await accWrapper.find('button[aria-label="关闭弹窗"]').trigger('click')
    await accWrapper.find('[data-testid="open-add-account-btn"]').trigger('click')
    expect((accWrapper.find('#new-acc-sk').element as HTMLInputElement).value).toBe('')

    // Concurrent claim conflict triggers refresh in UnassignedResourcesView
    const getSpy = vi.spyOn(apiClient, 'get')
    vi.spyOn(apiClient, 'post').mockRejectedValueOnce(
      new ApiError({
        status: 409,
        code: 'RESOURCE_CONFLICT',
        message: '资源已被其他管理员认领',
        requestId: 'req_claim_409',
        retryable: false,
      }),
    )

    const urWrapper = mount(UnassignedResourcesView, { global: { plugins: [router] } })
    await flushPromises()
    const beforeCalls = getSpy.mock.calls.filter(([p]) => p === '/api/v1/unassigned-resources').length

    await urWrapper.find('[data-testid="claim-btn-un_res_1"]').trigger('click')
    expect(urWrapper.find('[data-testid="claim-side-by-side-preview"]').exists()).toBe(true)
    await urWrapper.find('[data-testid="claim-resource-form"]').trigger('submit')
    await flushPromises()

    expect(urWrapper.find('[data-testid="claim-conflict-notice"]').exists()).toBe(true)
    const afterCalls = getSpy.mock.calls.filter(([p]) => p === '/api/v1/unassigned-resources').length
    expect(afterCalls).toBeGreaterThan(beforeCalls)
  })

  it('OwnershipTransfersView invalidates stale preview on input change and re-fetches scope after execution', async () => {
    const router = makeTestRouter('/users/transfers')
    await router.isReady()
    setAuthenticatedUser(adminUser)

    const getSpy = vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/instances') {
        return {
          items: MOCK_INSTANCES,
          pagination: { limit: 50, next_cursor: null, has_more: false, total_count: 1, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/users') {
        return {
          items: MOCK_USERS,
          pagination: { limit: 50, next_cursor: null, has_more: false, total_count: 3, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      return [] as never
    })

    vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/ownership-transfers/preview') return MOCK_TRANSFER_PREVIEW as never
      if (path === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ctok_tr', expires_at: new Date(Date.now() + 300_000).toISOString() } as never
      }
      if (path === '/api/v1/ownership-transfers') {
        return {
          transfer_id: 'tr_2',
          transferred_instance_ids: ['inst_sg_1'],
          revoked_schedule_ids: [],
          cancelled_destruction_ids: [],
          completed_at: new Date().toISOString(),
        } as never
      }
      return {} as never
    })

    const wrapper = mount(OwnershipTransfersView, { global: { plugins: [router] } })
    await flushPromises()

    await wrapper.find('[data-testid="transfer-select-inst-inst_sg_1"]').setValue(true)
    await wrapper.find('[data-testid="transfer-target-user-select"]').setValue('usr_admin_1')
    await wrapper.find('[data-testid="transfer-preview-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="transfer-side-by-side-summary"]').exists()).toBe(true)

    // Changing target invalidates stale preview
    await wrapper.find('[data-testid="transfer-target-user-select"]').setValue('usr_member_1')
    await flushPromises()
    expect(wrapper.find('[data-testid="transfer-preview-card"]').exists()).toBe(false)

    // Re-preview and execute -> verifies scope re-fetch
    await wrapper.find('[data-testid="transfer-preview-btn"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="gate-ledger-confirmed"]').setValue(true)
    const instCallsBefore = getSpy.mock.calls.filter(([p]) => p === '/api/v1/instances').length

    await wrapper.find('[data-testid="transfer-execute-btn"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      const instCallsAfter = getSpy.mock.calls.filter(([p]) => p === '/api/v1/instances').length
      expect(instCallsAfter).toBeGreaterThan(instCallsBefore)
    })
    wrapper.unmount()
  })

  it('UnassignedResourcesView clears stale success notice on subsequent 409 conflict (A-05)', async () => {
    const router = makeTestRouter('/accounts/unassigned')
    await router.isReady()
    setAuthenticatedUser(adminUser)

    const twoResources = [
      MOCK_UNASSIGNED[0]!,
      {
        ...MOCK_UNASSIGNED[0]!,
        id: 'un_res_2',
        cloud_name: 'legacy-sg-node-02',
      },
    ]

    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/unassigned-resources') {
        return {
          items: twoResources,
          pagination: { limit: 100, has_more: false, sort_by: 'discovered_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/accounts') {
        return {
          items: MOCK_ACCOUNTS,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/users') {
        return {
          items: MOCK_USERS,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      return [] as never
    })

    const postSpy = vi.spyOn(apiClient, 'post')
    postSpy.mockResolvedValueOnce({ ...MOCK_INSTANCES[0]!, id: 'inst_claimed_ok' } as never)
    postSpy.mockRejectedValueOnce(
      new ApiError({
        status: 409,
        code: 'ALREADY_CLAIMED',
        message: '资源已被其他管理员并发认领',
        requestId: 'req_claim_2_409',
        retryable: false,
      }),
    )

    const wrapper = mount(UnassignedResourcesView, { global: { plugins: [router] } })
    await flushPromises()

    // 1st claim succeeds -> shows green claim-success-notice
    await wrapper.find('[data-testid="claim-btn-un_res_1"]').trigger('click')
    await wrapper.find('[data-testid="claim-owner-select"]').setValue('usr_member_1')
    await wrapper.find('[data-testid="claim-resource-form"]').trigger('submit')
    await flushPromises()
    expect(wrapper.find('[data-testid="claim-success-notice"]').exists()).toBe(true)

    // 2nd claim hits 409 -> stale green claim-success-notice MUST be cleared
    await wrapper.find('[data-testid="claim-btn-un_res_2"]').trigger('click')
    await wrapper.find('[data-testid="claim-owner-select"]').setValue('usr_member_1')
    await wrapper.find('[data-testid="claim-resource-form"]').trigger('submit')
    await flushPromises()

    expect(wrapper.find('[data-testid="claim-conflict-notice"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="claim-success-notice"]').exists()).toBe(false)
  })

  it('AccountDetailView reloads on direct route param switch (A-06), exposes mobile delete button (A-07), and renders CredentialFormFields mobile action table (A-09)', async () => {
    const router = makeTestRouter('/accounts/acc_prod_1')
    await router.isReady()
    setAuthenticatedUser(adminUser)

    const getSpy = vi.spyOn(apiClient, 'get').mockImplementation(async (path, opts) => {
      const id = (opts?.params as { path?: { id?: string } } | undefined)?.path?.id
      if (path === '/api/v1/accounts/{id}') {
        return (id === 'acc_dev_2' ? MOCK_ACCOUNTS[1] : MOCK_ACCOUNTS[0]) as never
      }
      if (path === '/api/v1/accounts/{id}/regions') return MOCK_REGIONS as never
      if (path === '/api/v1/accounts/{id}/sync-status') return MOCK_SYNC_STATUS as never
      if (path === '/api/v1/accounts/{id}/credentials') return MOCK_CREDENTIALS as never
      if (path === '/api/v1/accounts/{id}/permissions') return MOCK_PERMISSIONS_SUMMARY as never
      if (path === '/api/v1/accounts/{id}/grants') return [] as never
      if (path === '/api/v1/users') {
        return {
          items: MOCK_USERS,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const wrapper = mount(AccountDetailView, { global: { plugins: [router] } })
    await flushPromises()
    expect(wrapper.text()).toContain('生产主账号-SG')

    // Check credentials tab includes mobile delete button matching desktop (A-07)
    await wrapper.find('[data-testid="tab-credentials"]').trigger('click')
    expect(wrapper.find('[data-testid="delete-cred-btn-cred_ak_1"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="mobile-delete-cred-btn-cred_ak_1"]').exists()).toBe(true)

    // Navigate directly to /accounts/acc_dev_2 -> watch(accountId) reloads new account (A-06)
    await router.push('/accounts/acc_dev_2')
    await flushPromises()
    expect(wrapper.text()).toContain('测试沙盒-JP')
    expect(
      getSpy.mock.calls.some(
        ([p, o]) =>
          p === '/api/v1/accounts/{id}' &&
          (o?.params as { path?: { id?: string } } | undefined)?.path?.id === 'acc_dev_2',
      ),
    ).toBe(true)

    // CredentialFormFields mobile cards fallback for "动作与拒绝行为表" (A-09)
    const credFields = mount(CredentialFormFields, {
      props: {
        modelValue: {
          kind: 'access_key',
          label: '',
          access_key_id: '',
          secret_access_key: '',
          role_arn: '',
          source_credential_id: '',
          external_id: '',
          session_name: 'cloudpilot-session',
          session_duration_seconds: 3600,
        },
      },
    })
    await credFields.find('[data-testid="toggle-iam-policy-viewer"]').trigger('click')
    const tableTab = credFields
      .findAll('[role="tab"]')
      .find((b) => b.text().includes('动作与拒绝行为表'))
    expect(tableTab).toBeDefined()
    await tableTab!.trigger('click')
    expect(credFields.find('[data-testid="iam-action-reference-panel"] .cp-table-wrap').exists()).toBe(true)
    expect(credFields.find('[data-testid="iam-action-reference-mobile-cards"]').exists()).toBe(true)
    expect(
      credFields.findAll('[data-testid="iam-action-reference-mobile-cards"] .cp-mobile-card').length,
    ).toBeGreaterThan(0)
  })
})
