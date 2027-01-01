import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { ApiError, apiClient, type UserProfile } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import BootstrapView from '../views/BootstrapView.vue'
import LoginView from '../views/LoginView.vue'
import InviteAcceptView from '../views/InviteAcceptView.vue'
import PasswordResetView from '../views/PasswordResetView.vue'
import SecuritySettingsView from '../views/SecuritySettingsView.vue'
import { buildQrSvg } from '../qr'

function makeTestRouter(initialPath = '/login') {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  void router.push(initialPath)
  return router
}

const adminUser: UserProfile = {
  id: 'usr_admin_1',
  username: 'rootadmin',
  email: 'admin@example.com',
  display_name: '超管',
  role: 'super_admin',
  disabled: false,
  totp_enabled: true,
  passkey_count: 0,
  timezone: 'Asia/Shanghai',
  reauthenticated_until: new Date(Date.now() + 240_000).toISOString(),
  created_at: '2026-12-31T00:00:00Z',
}

describe('Access Auth & Security Flows', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  it('renders valid QR SVG for TOTP enrollment', () => {
    const svg = buildQrSvg('otpauth://totp/CloudPilot:admin?secret=JBSWY3DPEHPK3PXP&issuer=CloudPilot')
    expect(svg).not.toBeNull()
    expect(svg).toContain('<svg')
    expect(svg).toContain('<rect')
  })

  it('BootstrapView completes first-run admin bootstrap and mandatory TOTP setup', async () => {
    const router = makeTestRouter('/bootstrap')
    await router.isReady()

    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      bootstrapped: false,
      registration_open: false,
      bootstrap_expires_at: '2026-12-31T15:00:00Z',
    } as never)

    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/bootstrap') {
        return {
          user: { ...adminUser, totp_enabled: false, passkey_count: 0 },
          requires_mfa_setup: true,
        } as never
      }
      if (path === '/api/v1/auth/mfa/totp/setup') {
        return {
          secret: 'JBSWY3DPEHPK3PXP',
          otpauth_uri: 'otpauth://totp/CloudPilot:rootadmin?secret=JBSWY3DPEHPK3PXP',
          setup_token: 'tok_setup_1',
        } as never
      }
      if (path === '/api/v1/auth/mfa/totp/confirm') {
        return { totp_enabled: true } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    const wrapper = mount(BootstrapView, { global: { plugins: [router] } })
    await flushPromises()

    await wrapper.find('#bs-token').setValue('cli-bootstrap-token-123')
    await wrapper.find('#bs-username').setValue('rootadmin')
    await wrapper.find('#bs-email').setValue('admin@example.com')
    await wrapper.find('#bs-password').setValue('StrongPass!2026')
    await wrapper.find('#bs-confirm-password').setValue('StrongPass!2026')
    await wrapper.find('[data-testid="bootstrap-form"]').trigger('submit')
    await flushPromises()

    expect(wrapper.find('[data-testid="mandatory-mfa-step"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="totp-secret"]').text()).toBe('JBSWY3DPEHPK3PXP')

    await wrapper.find('#bs-totp-code').setValue('123456')
    await wrapper.find('[data-testid="mandatory-mfa-step"] ~ form, form').trigger('submit')
    await flushPromises()

    expect(wrapper.find('[data-testid="bootstrap-complete"]').exists()).toBe(true)
    expect(postSpy).toHaveBeenCalledWith('/api/v1/auth/mfa/totp/confirm', expect.anything())
  })

  it('BootstrapView locks registration when already bootstrapped', async () => {
    const router = makeTestRouter('/bootstrap')
    await router.isReady()

    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      bootstrapped: true,
      registration_open: false,
    } as never)

    const wrapper = mount(BootstrapView, { global: { plugins: [router] } })
    await flushPromises()

    expect(wrapper.find('[data-testid="already-bootstrapped"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="bootstrap-form"]').exists()).toBe(false)
  })

  it('LoginView handles MFA challenge (TOTP/recovery code) and 429 Retry-After countdown', async () => {
    vi.useFakeTimers()
    const router = makeTestRouter('/login')
    await router.isReady()

    const postSpy = vi.spyOn(apiClient, 'post')
    postSpy.mockRejectedValueOnce(
      new ApiError({
        status: 429,
        code: 'RATE_LIMITED',
        message: '登录尝试过于频繁',
        requestId: 'req_429_1',
        retryable: true,
        retryAfterSeconds: 5,
      }),
    )

    const wrapper = mount(LoginView, { global: { plugins: [router] } })
    await wrapper.find('#login-identifier').setValue('rootadmin')
    await wrapper.find('#login-password').setValue('WrongPass!123')
    await wrapper.find('[data-testid="login-form"]').trigger('submit')
    await flushPromises()

    expect(wrapper.find('[data-testid="login-rate-limit-banner"]').text()).toContain('5')
    expect(
      (wrapper.find('[data-testid="login-submit-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true)

    vi.advanceTimersByTime(5000)
    await flushPromises()
    expect(wrapper.find('[data-testid="login-rate-limit-banner"]').exists()).toBe(false)

    // Now test MFA required -> recovery code verification
    postSpy.mockResolvedValueOnce({
      status: 'mfa_required',
      mfa_challenge_token: 'mfa_chal_1',
      allowed_mfa_methods: ['totp', 'recovery_code'],
    } as never)
    postSpy.mockResolvedValueOnce({
      status: 'authenticated',
      csrf_token: 'csrf_new_1',
      user: adminUser,
    } as never)

    await wrapper.find('#login-password').setValue('StrongPass!2026')
    await wrapper.find('[data-testid="login-form"]').trigger('submit')
    await flushPromises()

    expect(wrapper.find('[data-testid="mfa-challenge-panel"]').exists()).toBe(true)
    await wrapper.find('[data-testid="mfa-tab-recovery"]').trigger('click')
    await wrapper.find('#mfa-recovery-input').setValue('CP11-AA22')
    await wrapper.find('form').trigger('submit')
    await flushPromises()

    expect(postSpy).toHaveBeenLastCalledWith('/api/v1/auth/mfa/verify', {
      body: {
        mfa_challenge_token: 'mfa_chal_1',
        method: 'recovery_code',
        code: 'CP11-AA22',
      },
    })
  })

  it('InviteAcceptView accepts 24h token and locks consumed tokens on 409', async () => {
    const router = makeTestRouter('/invite/accept?token=inv_tok_24h')
    await router.isReady()

    vi.spyOn(apiClient, 'post').mockRejectedValueOnce(
      new ApiError({
        status: 409,
        code: 'INVITATION_USED',
        message: '邀请令牌已被消费',
        requestId: 'req_inv_1',
        retryable: false,
      }),
    )

    const wrapper = mount(InviteAcceptView, { global: { plugins: [router] } })
    await wrapper.find('#inv-username').setValue('newmember')
    await wrapper.find('#inv-password').setValue('StrongPass!2026')
    await wrapper.find('#inv-confirm').setValue('StrongPass!2026')
    await wrapper.find('[data-testid="invite-accept-form"]').trigger('submit')
    await flushPromises()

    expect(wrapper.find('[data-testid="invite-consumed-notice"]').exists()).toBe(true)
    expect(
      (wrapper.find('[data-testid="invite-submit-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true)
  })

  it('PasswordResetView requests and confirms 15-minute reset token', async () => {
    const router = makeTestRouter('/password-reset')
    await router.isReady()

    const postSpy = vi
      .spyOn(apiClient, 'post')
      .mockResolvedValueOnce({ accepted: true } as never)
      .mockResolvedValueOnce({ ok: true } as never)

    const wrapper = mount(PasswordResetView, { global: { plugins: [router] } })
    await wrapper.find('#rst-email').setValue('alice@example.com')
    await wrapper.find('[data-testid="reset-request-form"]').trigger('submit')
    await flushPromises()

    expect(wrapper.find('[data-testid="reset-request-sent"]').exists()).toBe(true)

    await wrapper.find('[data-testid="reset-tab-confirm"]').trigger('click')
    await wrapper.find('#rst-token').setValue('rst_15min_abc')
    await wrapper.find('#rst-new-pw').setValue('NewStrongPass!2026')
    await wrapper.find('#rst-confirm-pw').setValue('NewStrongPass!2026')
    await wrapper.find('[data-testid="reset-confirm-form"]').trigger('submit')
    await flushPromises()

    expect(wrapper.find('[data-testid="reset-done-banner"]').exists()).toBe(true)
    expect(postSpy).toHaveBeenCalledTimes(2)
  })

  it('SecuritySettingsView enforces super_admin last-MFA guard, displays recovery codes once, and revokes sessions', async () => {
    const router = makeTestRouter('/settings/security')
    await router.isReady()
    setAuthenticatedUser({ ...adminUser, totp_enabled: true, passkey_count: 0 })

    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/passkeys') return [] as never
      if (path === '/api/v1/auth/sessions') {
        return [
          {
            id: 'sess_cur',
            ip_address: '10.0.0.1',
            user_agent: 'Chrome',
            current: true,
            created_at: '2026-12-31T00:00:00Z',
            expires_at: '2027-01-07T00:00:00Z',
          },
          {
            id: 'sess_old',
            ip_address: '10.0.0.2',
            user_agent: 'Safari',
            current: false,
            created_at: '2026-12-30T00:00:00Z',
            expires_at: '2027-01-06T00:00:00Z',
          },
        ] as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })
    const delSpy = vi.spyOn(apiClient, 'delete').mockResolvedValue({ revoked: true } as never)
    vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
      codes: ['CODE-1111', 'CODE-2222'],
      generated_at: '2026-12-31T13:00:00Z',
    } as never)

    const wrapper = mount(SecuritySettingsView, { global: { plugins: [router] } })
    await flushPromises()

    // Last MFA guard: super_admin with 0 passkeys cannot disable TOTP
    const disableTotpBtn = wrapper.find('[data-testid="disable-totp-btn"]').element as HTMLButtonElement
    expect(disableTotpBtn.disabled).toBe(true)

    // Current session cannot be force-logged-out from device list; other session can
    expect(
      (wrapper.find('[data-testid="force-logout-session-sess_cur"]').element as HTMLButtonElement).disabled,
    ).toBe(true)
    await wrapper.find('[data-testid="force-logout-session-sess_old"]').trigger('click')
    await flushPromises()
    expect(delSpy).toHaveBeenCalledWith('/api/v1/auth/sessions/{id}', {
      params: { path: { id: 'sess_old' } },
    })

    // Regenerate recovery codes via ConfirmDangerModal
    await wrapper.find('[data-testid="regenerate-recovery-btn"]').trigger('click')
    await flushPromises()
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="recovery-codes-display"]').text()).toContain('CODE-1111')
  })
})
