import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient, type ApiSchemas, type UserProfile } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import UsersView from '../views/UsersView.vue'
import InvitationsView from '../views/InvitationsView.vue'
import UserDetailView from '../views/UserDetailView.vue'
import QuotasView from '../views/QuotasView.vue'
import { MOCK_BLUEPRINTS, MOCK_BUNDLES, MOCK_QUOTA, MOCK_USERS } from './fixtures'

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

const readonlyUser: UserProfile = {
  ...MOCK_USERS[2]!,
}

describe('Users, Invitations & Quotas Views', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
  })

  it('UsersView enforces 3-role visibility and last-super-admin disabled-reason guard', async () => {
    const router = makeTestRouter('/users')
    await router.isReady()

    // Readonly user cannot manage users
    setAuthenticatedUser(readonlyUser)
    const roWrapper = mount(UsersView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roWrapper.find('[data-testid="users-forbidden-notice"]').exists()).toBe(true)

    // Super admin sees users and last-super-admin guard
    setAuthenticatedUser(adminUser)
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      items: MOCK_USERS,
      pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
    } as never)

    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ctok_user_1' } as never
      }
      if (path === '/api/v1/users/{id}/disable') {
        return { ...MOCK_USERS[1]!, disabled: true } as never
      }
      if (path === '/api/v1/users/{id}/force-logout') {
        return { revoked_sessions: 3 } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    const wrapper = mount(UsersView, { global: { plugins: [router] } })
    await flushPromises()

    // Only 1 active super_admin in MOCK_USERS -> disable button MUST be disabled with reason
    const adminDisableBtn = wrapper.find('[data-testid="disable-user-btn-usr_admin_1"]')
      .element as HTMLButtonElement
    expect(adminDisableBtn.disabled).toBe(true)

    // Role edit modal blocks downgrading last super_admin
    await wrapper.find('[data-testid="edit-user-btn-usr_admin_1"]').trigger('click')
    await wrapper.find('#eu-role').setValue('member')
    expect(
      (wrapper.find('[data-testid="save-user-edit-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true)
    await wrapper.find('button[aria-label="关闭弹窗"]').trigger('click')

    // Member can be force-logged-out and disabled via ConfirmDangerModal + ConfirmationToken
    await wrapper.find('[data-testid="force-logout-btn-usr_member_1"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="users-notice"]').text()).toContain('3')

    await wrapper.find('[data-testid="disable-user-btn-usr_member_1"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')
    await flushPromises()

    expect(postSpy).toHaveBeenCalledWith('/api/v1/users/{id}/disable', {
      params: { path: { id: 'usr_member_1' } },
      confirmationToken: 'ctok_user_1',
    })
  })

  it('InvitationsView creates 24h invitation and revokes pending invite', async () => {
    const router = makeTestRouter('/users/invitations')
    await router.isReady()
    setAuthenticatedUser(adminUser)

    const invItem: ApiSchemas['InvitationItem'] = {
      id: 'inv_1',
      email: 'newbie@example.com',
      role: 'member',
      status: 'pending',
      expires_at: '2027-01-01T12:00:00Z',
      created_at: '2026-12-31T12:00:00Z',
    }

    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      items: [invItem],
      pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
    } as never)
    vi.spyOn(apiClient, 'post')
      .mockResolvedValueOnce({
        invitation: { ...invItem, id: 'inv_2', email: 'invitee@example.com' },
        invite_token: 'once_tok_24h',
      } as never)
      .mockResolvedValueOnce({ ...invItem, status: 'revoked' } as never)

    const wrapper = mount(InvitationsView, { global: { plugins: [router] } })
    await flushPromises()

    await wrapper.find('#inv-new-email').setValue('invitee@example.com')
    await wrapper.find('[data-testid="create-invitation-form"]').trigger('submit')
    await flushPromises()
    expect(wrapper.find('[data-testid="created-invite-banner"]').text()).toContain('once_tok_24h')

    await wrapper.find('[data-testid="revoke-inv-btn-inv_1"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="inv-row-inv_1"]').text()).toContain('已撤销')
  })

  it('UserDetailView validates all quota dimensions and submits with ConfirmationToken', async () => {
    const router = makeTestRouter('/users/usr_member_1')
    await router.isReady()
    setAuthenticatedUser(adminUser)

    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/users/{id}') return MOCK_USERS[1] as never
      if (path === '/api/v1/users/{id}/quotas') return MOCK_QUOTA as never
      if (path === '/api/v1/accounts') {
        return { items: [], pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
      }
      if (path === '/api/v1/catalog/bundles') return MOCK_BUNDLES as never
      if (path === '/api/v1/catalog/blueprints') return MOCK_BLUEPRINTS as never
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
      confirmation_token: 'ctok_quota_1',
    } as never)
    const putSpy = vi.spyOn(apiClient, 'put').mockResolvedValueOnce({
      ...MOCK_QUOTA,
      allow_auto_destroy: true,
    } as never)

    const wrapper = mount(UserDetailView, { global: { plugins: [router] } })
    await flushPromises()

    // Validation check: max_instance_price > monthly_budget triggers error
    await wrapper.find('#q-monthly-budget').setValue('10.00')
    await wrapper.find('#q-max-price').setValue('20.00')
    expect(wrapper.find('[data-testid="quota-validation-errors"]').text()).toContain(
      '最高单机月单价不能超过用户月度总预算',
    )
    expect((wrapper.find('[data-testid="save-quota-btn"]').element as HTMLButtonElement).disabled).toBe(true)

    // Fix budget and toggle allow_auto_destroy
    await wrapper.find('#q-monthly-budget').setValue('80.00')
    await wrapper.find('[data-testid="toggle-allow-auto-destroy"]').setValue(true)
    await wrapper.find('[data-testid="quota-editor-form"]').trigger('submit')
    await flushPromises()

    expect(putSpy).toHaveBeenCalledWith('/api/v1/users/{id}/quotas', {
      params: { path: { id: 'usr_member_1' } },
      body: expect.objectContaining({
        allow_auto_destroy: true,
        monthly_budget: expect.objectContaining({ amount_minor: 80000000, currency: 'USD' }),
      }),
      confirmationToken: 'ctok_quota_1',
    })
    expect(wrapper.find('[data-testid="user-quota-notice"]').exists()).toBe(true)
  })

  it('QuotasView displays live used/reserved/remaining/resets_at_utc and separates delayed billed vs committed cost', async () => {
    const router = makeTestRouter('/settings/quotas')
    await router.isReady()
    setAuthenticatedUser(readonlyUser)

    vi.spyOn(apiClient, 'get').mockResolvedValueOnce(MOCK_QUOTA as never)

    const wrapper = mount(QuotasView, { global: { plugins: [router] } })
    await flushPromises()

    expect(wrapper.find('[data-testid="readonly-quota-banner"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="delayed-billed-cost"]').text()).toBe('USD 14.25')
    expect(wrapper.find('[data-testid="committed-reserved-cost"]').text()).toBe('USD 7.50')
    expect(wrapper.find('[data-testid="my-quota-metrics"]').text()).toContain('2027-01-01 00:00:00 UTC')
    expect(wrapper.find('[data-testid="my-quota-metrics"]').text()).toContain('已用 (used)')
    expect(wrapper.find('[data-testid="my-quota-metrics"]').text()).toContain('预留 (reserved)')
    expect(wrapper.find('[data-testid="my-quota-metrics"]').text()).toContain('剩余 (remaining)')
  })
})
