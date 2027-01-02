import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { ApiError, apiClient, type ApiSchemas, type UserProfile } from '@/api/client'
import { routes } from '@/router'
import { closeReauthModal, resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import UsersView from '../views/UsersView.vue'
import InvitationsView from '../views/InvitationsView.vue'
import UserDetailView from '../views/UserDetailView.vue'
import QuotasView from '../views/QuotasView.vue'
import QuotaMetricCard from '../components/QuotaMetricCard.vue'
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

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith('/api/v1/users/{id}/disable', {
        params: { path: { id: 'usr_member_1' } },
        confirmationToken: 'ctok_user_1',
      })
    })
    roWrapper.unmount()
    wrapper.unmount()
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

    await vi.waitFor(() => {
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
    wrapper.unmount()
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
    expect(wrapper.find('[data-testid="quota-bar-used"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="quota-bar-reserved"]').exists()).toBe(true)
  })

  it('QuotaMetricCard distinguishes segmented used/reserved/limit/remaining, unlimited, and unavailable states', () => {
    const finite = mount(QuotaMetricCard, {
      props: {
        title: '实例存量台数',
        metric: { limit: 10, used: 4, reserved: 2, remaining: 4, reset_at: null },
      },
    })
    expect(finite.find('[data-testid="quota-bar-used"]').attributes('style')).toContain('40%')
    expect(finite.find('[data-testid="quota-bar-reserved"]').attributes('style')).toContain('20%')
    expect(finite.find('[data-testid="quota-limit-badge"]').text()).toContain('10')

    const unlimited = mount(QuotaMetricCard, {
      props: {
        title: '月度流量',
        isBytes: true,
        metric: { limit: null, used: 1024, reserved: 0, remaining: null, reset_at: null },
      },
    })
    expect(unlimited.find('[data-testid="quota-unlimited-badge"]').exists()).toBe(true)
    expect(unlimited.find('[data-testid="quota-unlimited-state"]').exists()).toBe(true)
    expect(unlimited.find('[data-testid="quota-remaining"]').text()).toBe('无限制')

    const unavailable = mount(QuotaMetricCard, {
      props: {
        title: '云端配额',
        unavailable: true,
        metric: null,
      },
    })
    expect(unavailable.find('[data-testid="quota-unavailable-badge"]').exists()).toBe(true)
    expect(unavailable.find('[data-testid="quota-unavailable-state"]').exists()).toBe(true)
    expect(unavailable.find('[data-testid="quota-used"]').text()).toBe('不可用')
  })

  it('UsersView renders UserAvatar and primary/secondary actions, InvitationsView distinguishes expired vs accepted vs revoked', async () => {
    const router = makeTestRouter('/users')
    await router.isReady()
    setAuthenticatedUser(adminUser)

    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/users') {
        return {
          items: MOCK_USERS,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/invitations') {
        return {
          items: [
            {
              id: 'inv_p',
              email: 'p@example.com',
              role: 'member',
              status: 'pending',
              expires_at: '2027-01-02T00:00:00Z',
              created_at: '2027-01-01T00:00:00Z',
            },
            {
              id: 'inv_a',
              email: 'a@example.com',
              role: 'member',
              status: 'accepted',
              expires_at: '2027-01-02T00:00:00Z',
              created_at: '2027-01-01T00:00:00Z',
            },
            {
              id: 'inv_e',
              email: 'e@example.com',
              role: 'readonly',
              status: 'expired',
              expires_at: '2026-12-30T00:00:00Z',
              created_at: '2026-12-29T00:00:00Z',
            },
          ],
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      return [] as never
    })

    const usersWrapper = mount(UsersView, { global: { plugins: [router] } })
    await flushPromises()
    expect(usersWrapper.find('.cp-table-card').exists()).toBe(true)
    expect(usersWrapper.find('.cp-user-avatar').exists()).toBe(true)
    expect(usersWrapper.find('[data-testid="open-invite-modal-btn"]').classes()).toContain('cp-btn-primary')
    expect(usersWrapper.find('[data-testid="open-create-user-btn"]').classes()).not.toContain('cp-btn-primary')

    const invWrapper = mount(InvitationsView, { global: { plugins: [router] } })
    await flushPromises()
    expect(invWrapper.find('[data-testid="inv-status-pending"]').text()).toContain('待激活')
    expect(invWrapper.find('[data-testid="inv-status-accepted"]').text()).toContain('已使用')
    expect(invWrapper.find('[data-testid="inv-status-expired"]').text()).toContain('已过期')
    expect((invWrapper.find('[data-testid="revoke-inv-btn-inv_a"]').element as HTMLButtonElement).disabled).toBe(true)
    expect((invWrapper.find('[data-testid="revoke-inv-btn-inv_e"]').element as HTMLButtonElement).disabled).toBe(true)
  })

  it('UserDetailView clears stale user-quota-notice on cancelled re-auth or failed save (A-01) and reloads on userId route change (A-06)', async () => {
    const router = makeTestRouter('/users/usr_member_1')
    await router.isReady()
    setAuthenticatedUser(adminUser)

    const getSpy = vi.spyOn(apiClient, 'get').mockImplementation(async (path, opts) => {
      const id = (opts?.params as { path?: { id?: string } } | undefined)?.path?.id
      if (path === '/api/v1/users/{id}') {
        return (id === 'usr_readonly_1' ? MOCK_USERS[2] : MOCK_USERS[1]) as never
      }
      if (path === '/api/v1/users/{id}/quotas') {
        return { ...MOCK_QUOTA, user_id: id || 'usr_member_1' } as never
      }
      if (path === '/api/v1/accounts') {
        return { items: [], pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
      }
      if (path === '/api/v1/catalog/bundles') return MOCK_BUNDLES as never
      if (path === '/api/v1/catalog/blueprints') return MOCK_BLUEPRINTS as never
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({
      confirmation_token: 'ctok_quota_ok',
    } as never)
    const putSpy = vi.spyOn(apiClient, 'put')
    putSpy.mockResolvedValueOnce({ ...MOCK_QUOTA, allow_auto_destroy: true } as never)

    const wrapper = mount(UserDetailView, { global: { plugins: [router] } })
    await flushPromises()

    // 1) Initial save succeeds -> green user-quota-notice appears
    await wrapper.find('[data-testid="quota-editor-form"]').trigger('submit')
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="user-quota-notice"]').exists()).toBe(true)
    })

    // 2) Expire re-auth and cancel re-auth modal on next save -> stale green notice MUST NOT stay visible
    setAuthenticatedUser({ ...adminUser, reauthenticated_until: null })
    const submitPromise = wrapper.find('[data-testid="quota-editor-form"]').trigger('submit')
    await flushPromises()
    closeReauthModal(false)
    await submitPromise
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="user-quota-notice"]').exists()).toBe(false)
    })

    // 3) Re-authenticate, succeed once, then fail next save with ApiError -> stale notice cleared & error shown
    setAuthenticatedUser(adminUser)
    putSpy.mockResolvedValueOnce({ ...MOCK_QUOTA } as never)
    await wrapper.find('[data-testid="quota-editor-form"]').trigger('submit')
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="user-quota-notice"]').exists()).toBe(true)
    })

    putSpy.mockRejectedValueOnce(
      new ApiError({
        status: 400,
        code: 'QUOTA_INVALID',
        message: '配额校验失败',
        requestId: 'req_quota_fail',
        retryable: false,
      }),
    )
    await wrapper.find('[data-testid="quota-editor-form"]').trigger('submit')
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="user-quota-notice"]').exists()).toBe(false)
      expect(wrapper.find('[data-testid="global-error-banner"]').exists()).toBe(true)
      expect(postSpy).toHaveBeenCalled()
    })

    // 4) Navigating directly to /users/usr_readonly_1 reloads fresh user data (A-06)
    await router.push('/users/usr_readonly_1')
    await vi.waitFor(() => {
      expect(wrapper.text()).toContain('审计观察员')
      expect(
        getSpy.mock.calls.some(
          ([p, o]) =>
            p === '/api/v1/users/{id}' &&
            (o?.params as { path?: { id?: string } } | undefined)?.path?.id === 'usr_readonly_1',
        ),
      ).toBe(true)
    })
    wrapper.unmount()
  })

  it('QuotaMetricCard renders explicit exhausted danger styling for limit=0 and remaining=0 (A-10)', () => {
    const zeroLimit = mount(QuotaMetricCard, {
      props: {
        title: '实例存量台数',
        metric: { limit: 0, used: 0, reserved: 0, remaining: 0, reset_at: null },
      },
    })
    expect(zeroLimit.find('[data-testid="quota-limit-badge"]').classes()).toContain('cp-badge-danger')
    expect(zeroLimit.find('[data-testid="quota-limit-badge"]').text()).toContain('已耗尽')
    expect(zeroLimit.find('[data-testid="quota-exhausted-state"]').exists()).toBe(true)
    expect(zeroLimit.find('[data-testid="quota-bar-exhausted"]').classes()).toContain('is-danger')

    const zeroRemaining = mount(QuotaMetricCard, {
      props: {
        title: '每日创建次数',
        metric: { limit: 5, used: 5, reserved: 0, remaining: 0, reset_at: null },
      },
    })
    expect(zeroRemaining.find('[data-testid="quota-limit-badge"]').classes()).toContain('cp-badge-danger')
    expect(zeroRemaining.find('[data-testid="quota-limit-badge"]').text()).toContain('已耗尽')
    expect(zeroRemaining.find('[data-testid="quota-exhausted-state"]').exists()).toBe(true)
    expect(zeroRemaining.find('[data-testid="quota-bar-used"]').classes()).toContain('is-danger')
  })

  it('QuotasView performs strictly read-only GET requests with zero write calls', async () => {
    const router = makeTestRouter('/settings/quotas')
    await router.isReady()
    setAuthenticatedUser(readonlyUser)

    const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValueOnce(MOCK_QUOTA as never)
    const postSpy = vi.spyOn(apiClient, 'post')
    const putSpy = vi.spyOn(apiClient, 'put')
    const patchSpy = vi.spyOn(apiClient, 'patch')
    const deleteSpy = vi.spyOn(apiClient, 'delete')

    const wrapper = mount(QuotasView, { global: { plugins: [router] } })
    await flushPromises()

    expect(getSpy).toHaveBeenCalledWith('/api/v1/me/quotas')
    expect(postSpy).not.toHaveBeenCalled()
    expect(putSpy).not.toHaveBeenCalled()
    expect(patchSpy).not.toHaveBeenCalled()
    expect(deleteSpy).not.toHaveBeenCalled()
    expect(wrapper.find('[data-testid="my-quota-metrics"]').exists()).toBe(true)
    wrapper.unmount()
  })
})
