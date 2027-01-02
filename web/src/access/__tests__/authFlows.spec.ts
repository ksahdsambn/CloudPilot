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
import { runPasskeyAssertion, runPasskeyRegistration } from '../helpers'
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

  it('renders valid QR SVG for short, production-length (Version >= 7), and long TOTP URIs with 4-module quiet zone', () => {
    const shortSvg = buildQrSvg('otpauth://totp/CloudPilot:admin?secret=JBSWY3DPEHPK3PXP&issuer=CloudPilot')
    expect(shortSvg).not.toBeNull()
    expect(shortSvg).toContain('<svg')
    expect(shortSvg).toContain('<rect')

    const prodSizedUri =
      'otpauth://totp/CloudPilot:admin%40prod.cloudpilot.example.org?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=CloudPilot&algorithm=SHA1&digits=6&period=30'
    const prodSvg = buildQrSvg(prodSizedUri, 184)
    expect(prodSvg).not.toBeNull()
    // 153 bytes -> Version 9 ECC M (max 180 bytes) -> 53x53 + 8 (4-module quiet zone each side) = 61x61
    expect(prodSvg).toContain('viewBox="0 0 61 61"')

    const longUri =
      'otpauth://totp/CloudPilot:very-long-administrator-email-address%40production.subdomain.example.org?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=CloudPilotEnterpriseConsole&algorithm=SHA1&digits=6&period=30'
    const longSvg = buildQrSvg(longUri, 184)
    expect(longSvg).not.toBeNull()
    expect(longSvg).toContain('<rect')
  })

  it('unwraps webauthn-rs nested publicKey options for Passkey registration and assertion', async () => {
    const createMock = vi.fn(async (options: CredentialCreationOptions) => {
      expect(options.publicKey).toBeDefined()
      expect(options.publicKey?.challenge).toBeInstanceOf(Uint8Array)
      expect(options.publicKey?.user?.id).toBeInstanceOf(Uint8Array)
      expect(options.publicKey?.excludeCredentials?.[0]?.id).toBeInstanceOf(Uint8Array)
      expect((options.publicKey?.extensions as Record<string, unknown>)?.uvm).toBeUndefined()
      return {
        id: 'cred_reg_1',
        rawId: new Uint8Array([1, 2, 3, 4]).buffer,
        type: 'public-key',
        getClientExtensionResults: () => ({ credProps: { rk: true } }),
        response: {
          clientDataJSON: new Uint8Array([10, 20]).buffer,
          attestationObject: new Uint8Array([30, 40]).buffer,
          getTransports: () => ['internal'],
        },
      } as unknown as PublicKeyCredential
    })

    const getMock = vi.fn(async (options: CredentialRequestOptions) => {
      expect(options.publicKey).toBeDefined()
      expect(options.publicKey?.challenge).toBeInstanceOf(Uint8Array)
      expect(options.publicKey?.allowCredentials?.[0]?.id).toBeInstanceOf(Uint8Array)
      return {
        id: 'cred_auth_1',
        rawId: new Uint8Array([5, 6, 7]).buffer,
        type: 'public-key',
        getClientExtensionResults: () => ({}),
        response: {
          clientDataJSON: new Uint8Array([11, 12]).buffer,
          authenticatorData: new Uint8Array([13, 14]).buffer,
          signature: new Uint8Array([15, 16]).buffer,
          userHandle: new Uint8Array([17, 18]).buffer,
        },
      } as unknown as PublicKeyCredential
    })

    vi.stubGlobal('navigator', {
      credentials: {
        create: createMock,
        get: getMock,
      },
    })

    const regResult = await runPasskeyRegistration({
      publicKey: {
        rp: { name: 'CloudPilot', id: 'cloudpilot.example.com' },
        user: { id: 'dXNlcl8x', name: 'admin', displayName: 'Admin' },
        challenge: 'Y2hhbGxlbmdlXzE',
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        excludeCredentials: [{ type: 'public-key', id: 'ZXhjbHVkZV8x', transports: null }],
        extensions: { credProps: true, uvm: null },
      },
    })
    expect(createMock).toHaveBeenCalledTimes(1)
    expect(regResult.id).toBe('cred_reg_1')
    expect(regResult.extensions).toEqual({ credProps: { rk: true } })
    expect((regResult.response as Record<string, unknown>).transports).toEqual(['internal'])

    const authResult = await runPasskeyAssertion({
      publicKey: {
        challenge: 'Y2hhbGxlbmdlXzI',
        rpId: 'cloudpilot.example.com',
        allowCredentials: [{ type: 'public-key', id: 'YWxsb3dfMQ', transports: null }],
        extensions: null,
      },
    })
    expect(getMock).toHaveBeenCalledTimes(1)
    expect(authResult.id).toBe('cred_auth_1')
    expect(authResult.extensions).toEqual({})
    expect((authResult.response as Record<string, unknown>).userHandle).toBe('ERI')

    vi.unstubAllGlobals()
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
    expect(wrapper.find('[data-testid="current-session-badge"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="session-row-sess_cur"]').classes()).toContain('cp-session-current')

    // Hide/clear recovery codes clears secret from DOM
    await wrapper.find('[data-testid="clear-recovery-codes-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="recovery-codes-display"]').exists()).toBe(false)
  })

  it('LoginView renders 440px auth card with BrandMark, normalizes full-string TOTP paste, clears stale errors, and enforces safe redirect', async () => {
    const router = makeTestRouter('/login?reason=expired&redirect=//evil.example.com')
    await router.isReady()
    const pushSpy = vi.spyOn(router, 'push')

    const postSpy = vi.spyOn(apiClient, 'post')
    postSpy.mockResolvedValueOnce({
      status: 'mfa_required',
      mfa_challenge_token: 'mfa_chal_paste',
      allowed_mfa_methods: ['totp', 'recovery_code'],
    } as never)
    // First MFA attempt fails with error, then switching method clears stale error
    postSpy.mockRejectedValueOnce(
      new ApiError({
        status: 401,
        code: 'INVALID_MFA',
        message: '动态验证码错误',
        requestId: 'req_mfa_err',
        retryable: false,
      }),
    )
    postSpy.mockResolvedValueOnce({
      status: 'authenticated',
      csrf_token: 'csrf_ok',
      user: adminUser,
    } as never)

    const wrapper = mount(LoginView, { global: { plugins: [router] } })
    await flushPromises()

    expect(wrapper.find('.cp-auth-card').exists()).toBe(true)
    expect(wrapper.find('.cp-brand-mark').exists()).toBe(true)
    expect(wrapper.find('[data-testid="session-revoked-notice"]').text()).toContain('已过期')
    expect(wrapper.find('[data-testid="passkey-login-btn"]').exists()).toBe(true)

    // Toggle password visibility
    expect(wrapper.find('#login-password').attributes('type')).toBe('password')
    await wrapper.find('[data-testid="login-password-toggle"]').trigger('click')
    expect(wrapper.find('#login-password').attributes('type')).toBe('text')

    await wrapper.find('#login-identifier').setValue('rootadmin')
    await wrapper.find('#login-password').setValue('StrongPass!2026')
    await wrapper.find('[data-testid="login-form"]').trigger('submit')
    await flushPromises()

    // Full-string paste normalization for TOTP ("123 456" -> "123456")
    await wrapper.find('#mfa-totp-input').setValue('123 456')
    expect((wrapper.find('#mfa-totp-input').element as HTMLInputElement).value).toBe('123456')
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(wrapper.find('[data-testid="global-error-banner"]').exists()).toBe(true)

    // Switching MFA tab clears stale error
    await wrapper.find('[data-testid="mfa-tab-recovery"]').trigger('click')
    expect(wrapper.find('[data-testid="global-error-banner"]').exists()).toBe(false)

    await wrapper.find('#mfa-recovery-input').setValue('  CP99-ZZ88  ')
    await wrapper.find('form').trigger('submit')
    await flushPromises()

    // Unsafe external protocol-relative redirect falls back to /overview
    expect(pushSpy).toHaveBeenCalledWith('/overview')
  })

  it('SecuritySettingsView enforces last-Passkey guard and clears TOTP secrets on cancel', async () => {
    const router = makeTestRouter('/settings/security')
    await router.isReady()
    setAuthenticatedUser({ ...adminUser, totp_enabled: false, passkey_count: 1 })

    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/passkeys') {
        return [
          {
            id: 'pk_only',
            label: 'Only Key',
            created_at: '2026-12-31T00:00:00Z',
            last_used_at: null,
          },
        ] as never
      }
      if (path === '/api/v1/auth/sessions') return [] as never
      throw new Error(`Unexpected GET ${String(path)}`)
    })
    vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
      secret: 'SECRETBASE32TEST',
      otpauth_uri: 'otpauth://totp/CloudPilot:rootadmin?secret=SECRETBASE32TEST',
      setup_token: 'tok_sec_1',
    } as never)

    const wrapper = mount(SecuritySettingsView, { global: { plugins: [router] } })
    await flushPromises()

    // Last Passkey cannot be removed when TOTP is disabled
    const delPkBtn = wrapper.find('[data-testid="delete-passkey-pk_only"]').element as HTMLButtonElement
    expect(delPkBtn.disabled).toBe(true)

    // Start TOTP setup -> shows secret -> cancel clears secret panel
    await wrapper.find('[data-testid="start-totp-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="security-totp-secret"]').text()).toBe('SECRETBASE32TEST')

    await wrapper.find('[data-testid="cancel-totp-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="totp-setup-panel"]').exists()).toBe(false)
  })

  it('BootstrapView locks bootstrap form on concurrent 409 ALREADY_BOOTSTRAPPED error (A-02) and handles real TOTP paste (A-03)', async () => {
    const router = makeTestRouter('/bootstrap')
    await router.isReady()

    // Case 1: Concurrent 409 locks bootstrap entry
    const getSpy = vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      bootstrapped: false,
      registration_open: false,
    } as never)
    getSpy.mockResolvedValueOnce({
      bootstrapped: true,
      registration_open: false,
    } as never)

    vi.spyOn(apiClient, 'post').mockRejectedValueOnce(
      new ApiError({
        status: 409,
        code: 'ALREADY_BOOTSTRAPPED',
        message: '系统已由其他管理员完成初始化',
        requestId: 'req_bs_409',
        retryable: false,
      }),
    )

    const lockWrapper = mount(BootstrapView, { global: { plugins: [router] } })
    await flushPromises()

    await lockWrapper.find('#bs-token').setValue('cli-bootstrap-token-409')
    await lockWrapper.find('#bs-username').setValue('rootadmin')
    await lockWrapper.find('#bs-email').setValue('admin@example.com')
    await lockWrapper.find('#bs-password').setValue('StrongPass!2026')
    await lockWrapper.find('#bs-confirm-password').setValue('StrongPass!2026')
    await lockWrapper.find('[data-testid="bootstrap-form"]').trigger('submit')
    await flushPromises()

    expect(lockWrapper.find('[data-testid="already-bootstrapped"]').exists()).toBe(true)
    expect(lockWrapper.find('[data-testid="bootstrap-form"]').exists()).toBe(false)
    expect(lockWrapper.find('[data-testid="global-error-banner"]').exists()).toBe(true)

    // Case 2: Real paste event ("123 456" -> "123456") in BootstrapView TOTP input
    getSpy.mockResolvedValueOnce({
      bootstrapped: false,
      registration_open: false,
    } as never)
    vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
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
          setup_token: 'tok_setup_paste',
        } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    const pasteWrapper = mount(BootstrapView, { global: { plugins: [router] } })
    await flushPromises()
    await pasteWrapper.find('#bs-token').setValue('cli-bootstrap-token-paste')
    await pasteWrapper.find('#bs-username').setValue('rootadmin')
    await pasteWrapper.find('#bs-email').setValue('admin@example.com')
    await pasteWrapper.find('#bs-password').setValue('StrongPass!2026')
    await pasteWrapper.find('#bs-confirm-password').setValue('StrongPass!2026')
    await pasteWrapper.find('[data-testid="bootstrap-form"]').trigger('submit')
    await flushPromises()

    const bsTotpInput = pasteWrapper.find('#bs-totp-code')
    await bsTotpInput.trigger('paste', {
      clipboardData: { getData: () => '123 456' },
    })
    expect((bsTotpInput.element as HTMLInputElement).value).toBe('123456')
    expect(
      (pasteWrapper.find('[data-testid="bs-totp-confirm-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(false)
  })

  it('LoginView handles Stage 3 TOTP load failure fallback retry (A-04) and real paste event in Stage 2 & 3 (A-03)', async () => {
    const router = makeTestRouter('/login')
    await router.isReady()

    // Stage 2 real paste event ("123 456" -> "123456")
    const postSpy = vi.spyOn(apiClient, 'post')
    postSpy.mockResolvedValueOnce({
      status: 'mfa_required',
      mfa_challenge_token: 'mfa_chal_real_paste',
      allowed_mfa_methods: ['totp', 'recovery_code'],
    } as never)

    const w2 = mount(LoginView, { global: { plugins: [router] } })
    await w2.find('#login-identifier').setValue('rootadmin')
    await w2.find('#login-password').setValue('StrongPass!2026')
    await w2.find('[data-testid="login-form"]').trigger('submit')
    await flushPromises()

    const stage2Input = w2.find('#mfa-totp-input')
    await stage2Input.trigger('paste', {
      clipboardData: { getData: () => '123 456' },
    })
    expect((stage2Input.element as HTMLInputElement).value).toBe('123456')
    expect(
      (w2.find('[data-testid="mfa-verify-submit-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(false)

    // Stage 3: initial setupTotp fails -> fallback retry button renders -> retry succeeds -> real paste works
    postSpy.mockResolvedValueOnce({
      status: 'mfa_enrollment_required',
      user: { ...adminUser, totp_enabled: false, passkey_count: 0 },
    } as never)
    postSpy.mockRejectedValueOnce(
      new ApiError({
        status: 503,
        code: 'SERVICE_UNAVAILABLE',
        message: 'TOTP 生成服务暂时不可用',
        requestId: 'req_totp_503',
        retryable: true,
      }),
    )
    postSpy.mockResolvedValueOnce({
      secret: 'ENROLLRETRYSECRET',
      otpauth_uri: 'otpauth://totp/CloudPilot:rootadmin?secret=ENROLLRETRYSECRET',
      setup_token: 'tok_retry_1',
    } as never)

    const w3 = mount(LoginView, { global: { plugins: [router] } })
    await w3.find('#login-identifier').setValue('rootadmin')
    await w3.find('#login-password').setValue('StrongPass!2026')
    await w3.find('[data-testid="login-form"]').trigger('submit')
    await flushPromises()

    expect(w3.find('[data-testid="login-mfa-enroll-panel"]').exists()).toBe(true)
    expect(w3.find('[data-testid="login-enroll-totp-fallback"]').exists()).toBe(true)
    expect(w3.find('[data-testid="login-enroll-totp-retry-btn"]').exists()).toBe(true)

    await w3.find('[data-testid="login-enroll-totp-retry-btn"]').trigger('click')
    await flushPromises()

    expect(w3.find('[data-testid="login-enroll-totp-fallback"]').exists()).toBe(false)
    const enrollInput = w3.find('#login-enroll-totp')
    expect(enrollInput.exists()).toBe(true)
    await enrollInput.trigger('paste', {
      clipboardData: { getData: () => '123 456' },
    })
    expect((enrollInput.element as HTMLInputElement).value).toBe('123456')
  })

  it('SecuritySettingsView routes non-ApiError Passkey failure to error banner (A-08) and supports real TOTP paste (A-03)', async () => {
    const router = makeTestRouter('/settings/security')
    await router.isReady()
    setAuthenticatedUser({ ...adminUser, totp_enabled: false, passkey_count: 1 })

    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/passkeys') return [] as never
      if (path === '/api/v1/auth/sessions') return [] as never
      throw new Error(`Unexpected GET ${String(path)}`)
    })
    vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/passkeys/register/options') {
        return {
          challenge_id: 'ch_pk_cancel',
          public_key_options: {
            challenge: 'Y2hhbGxlbmdlXzE',
            rp: { name: 'CloudPilot', id: 'cloudpilot.local' },
            user: { id: 'dXNlcl8x', name: 'rootadmin', displayName: '超管' },
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          },
        } as never
      }
      if (path === '/api/v1/auth/mfa/totp/setup') {
        return {
          secret: 'SECPASTESECRET',
          otpauth_uri: 'otpauth://totp/CloudPilot:rootadmin?secret=SECPASTESECRET',
          setup_token: 'tok_sec_paste',
        } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    // Simulate WebAuthn user cancellation (non-ApiError)
    vi.stubGlobal('navigator', {
      credentials: {
        create: vi.fn().mockRejectedValueOnce(new Error('用户取消了安全密钥授权')),
        get: vi.fn(),
      },
    })

    const wrapper = mount(SecuritySettingsView, { global: { plugins: [router] } })
    await flushPromises()

    await wrapper.find('[data-testid="register-passkey-btn"]').trigger('submit')
    await flushPromises()

    // MUST render inside ErrorBanner, NEVER inside green security-notice
    expect(wrapper.find('[data-testid="global-error-banner"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="global-error-banner"]').text()).toContain('用户取消了安全密钥授权')
    expect(wrapper.find('[data-testid="security-notice"]').exists()).toBe(false)

    // Real paste event ("123 456" -> "123456") in SecuritySettingsView TOTP input
    await wrapper.find('[data-testid="start-totp-btn"]').trigger('click')
    await flushPromises()
    const secTotpInput = wrapper.find('#sec-totp-code')
    await secTotpInput.trigger('paste', {
      clipboardData: { getData: () => '123 456' },
    })
    expect((secTotpInput.element as HTMLInputElement).value).toBe('123456')
    expect(
      (wrapper.find('[data-testid="confirm-totp-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(false)

    vi.unstubAllGlobals()
  })

  it('InviteAcceptView handles 410 expired, 404 invalid, and happy-path activation, and PasswordResetView recovers from 410 expired token', async () => {
    // 1) InviteAcceptView: 410 expired -> notice + locked -> entering new token unlocks -> 404 invalid -> happy path
    const invRouter = makeTestRouter('/invite/accept?token=inv_expired_1')
    await invRouter.isReady()

    const postSpy = vi.spyOn(apiClient, 'post')
    postSpy.mockRejectedValueOnce(
      new ApiError({
        status: 410,
        code: 'INVITATION_EXPIRED',
        message: '邀请已过期',
        requestId: 'req_inv_410',
        retryable: false,
      }),
    )
    postSpy.mockRejectedValueOnce(
      new ApiError({
        status: 404,
        code: 'INVITATION_INVALID',
        message: '邀请令牌不存在',
        requestId: 'req_inv_404',
        retryable: false,
      }),
    )
    postSpy.mockResolvedValueOnce({
      ...adminUser,
      id: 'usr_invited_ok',
      username: 'newmember',
      role: 'member',
    } as never)

    const invWrapper = mount(InviteAcceptView, { global: { plugins: [invRouter] } })
    await invWrapper.find('#inv-username').setValue('newmember')
    await invWrapper.find('#inv-password').setValue('StrongPass!2026')
    await invWrapper.find('#inv-confirm').setValue('StrongPass!2026')
    await invWrapper.find('[data-testid="invite-accept-form"]').trigger('submit')
    await flushPromises()

    expect(invWrapper.find('[data-testid="invite-consumed-notice"]').text()).toContain('24 小时有效期')
    expect(
      (invWrapper.find('[data-testid="invite-submit-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true)

    // Typing a new token clears the lock -> submit -> 404 invalid
    await invWrapper.find('#inv-token').setValue('inv_not_found_2')
    expect(invWrapper.find('[data-testid="invite-consumed-notice"]').exists()).toBe(false)
    await invWrapper.find('[data-testid="invite-accept-form"]').trigger('submit')
    await flushPromises()
    expect(invWrapper.find('[data-testid="invite-consumed-notice"]').text()).toContain('无效或不存在')

    // Valid token succeeds -> form replaced by success card
    await invWrapper.find('#inv-token').setValue('inv_valid_3')
    await invWrapper.find('[data-testid="invite-accept-form"]').trigger('submit')
    await flushPromises()
    expect(invWrapper.find('[data-testid="invite-accepted-card"]').exists()).toBe(true)
    expect(invWrapper.find('[data-testid="invite-accept-form"]').exists()).toBe(false)

    // 2) PasswordResetView: 410 expired token recovery back to request tab
    const rstRouter = makeTestRouter('/password-reset?token=rst_expired_1')
    await rstRouter.isReady()
    postSpy.mockRejectedValueOnce(
      new ApiError({
        status: 410,
        code: 'TOKEN_EXPIRED',
        message: '重置令牌已过期',
        requestId: 'req_rst_410',
        retryable: false,
      }),
    )

    const rstWrapper = mount(PasswordResetView, { global: { plugins: [rstRouter] } })
    await rstWrapper.find('#rst-new-pw').setValue('NewStrongPass!2026')
    await rstWrapper.find('#rst-confirm-pw').setValue('NewStrongPass!2026')
    await rstWrapper.find('[data-testid="reset-confirm-form"]').trigger('submit')
    await flushPromises()

    const invalidBox = rstWrapper.find('[data-testid="reset-token-invalid-notice"]')
    expect(invalidBox.exists()).toBe(true)
    expect(invalidBox.text()).toContain('15 分钟有效期')
    expect(
      (rstWrapper.find('[data-testid="reset-confirm-submit"]').element as HTMLButtonElement).disabled,
    ).toBe(true)

    // Clicking recovery button switches back to request tab and clears error
    await invalidBox.find('button').trigger('click')
    await flushPromises()
    expect(rstWrapper.find('[data-testid="reset-request-form"]').exists()).toBe(true)
    expect(rstWrapper.find('[data-testid="global-error-banner"]').exists()).toBe(false)
  })
})
