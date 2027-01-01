import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { mount } from '@vue/test-utils'
import { nextTick } from 'vue'
import ReauthPromptModal from '../ReauthPromptModal.vue'
import { resetAuthStoreForTest, setAuthenticatedUser } from '../authStore'
import { ApiError, apiClient } from '@/api/client'

describe('ReauthPromptModal', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
    setAuthenticatedUser({
      id: 'u_admin',
      username: 'admin',
      email: 'admin@example.com',
      display_name: '管理员',
      role: 'super_admin',
      disabled: false,
      totp_enabled: false,
      passkey_count: 1,
      timezone: 'Asia/Shanghai',
      created_at: '2026-12-31T00:00:00Z',
    })
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
    document.body.innerHTML = ''
  })

  it('submits password reauth and updates authenticated session', async () => {
    const until = new Date(Date.now() + 300_000).toISOString()
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValueOnce({
      reauthenticated_until: until,
    } as never)

    const wrapper = mount(ReauthPromptModal, {
      attachTo: document.body,
      props: {
        open: true,
        actionLabel: '修改云凭据',
      },
    })

    await wrapper.get('[data-testid="reauth-password-input"]').setValue('correct-horse-battery')
    await wrapper.get('form').trigger('submit.prevent')
    await nextTick()

    expect(postSpy).toHaveBeenCalledWith('/api/v1/auth/reauth', {
      body: { method: 'password', password: 'correct-horse-battery' },
    })
    expect(wrapper.emitted('verified')?.[0]).toEqual([until])
    wrapper.unmount()
  })

  it('switches to TOTP tab and displays ApiError request_id on failure', async () => {
    vi.spyOn(apiClient, 'post').mockRejectedValueOnce(
      new ApiError({
        status: 401,
        code: 'INVALID_TOTP',
        message: 'TOTP 验证码无效',
        requestId: 'req_totp_99',
        retryable: false,
      }),
    )

    const wrapper = mount(ReauthPromptModal, {
      attachTo: document.body,
      props: {
        open: true,
      },
    })

    await wrapper.get('[data-testid="reauth-tab-totp"]').trigger('click')
    await wrapper.get('[data-testid="reauth-totp-input"]').setValue('123456')
    await wrapper.get('form').trigger('submit.prevent')
    await nextTick()
    await nextTick()

    const errBox = wrapper.get('[data-testid="reauth-error-msg"]')
    expect(errBox.text()).toContain('TOTP 验证码无效')
    expect(errBox.text()).toContain('req_totp_99')
    wrapper.unmount()
  })
})
