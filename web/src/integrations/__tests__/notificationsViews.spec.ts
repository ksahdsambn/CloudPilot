import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { ApiError, apiClient, type UserProfile } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import NotificationChannelsView from '../views/NotificationChannelsView.vue'
import NotificationRulesView from '../views/NotificationRulesView.vue'
import NotificationDigestView from '../views/NotificationDigestView.vue'
import NotificationHistoryView from '../views/NotificationHistoryView.vue'
import {
  MOCK_NOTIFICATION_CHANNELS,
  MOCK_NOTIFICATION_DIGEST,
  MOCK_NOTIFICATION_HISTORY,
  MOCK_NOTIFICATION_RULES,
  MOCK_USERS,
} from './fixtures'

async function makeTestRouter(user: UserProfile, initialPath: string) {
  setAuthenticatedUser(user)
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  await router.push(initialPath)
  await router.isReady()
  return router
}

const adminUser: UserProfile = { ...MOCK_USERS[0]! }
const memberUser: UserProfile = { ...MOCK_USERS[1]! }
const readonlyUser: UserProfile = { ...MOCK_USERS[2]! }

const PAGE_META = { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' as const }

describe('Notifications & Alerts Views (Channels, Rules, Digest, History/Receipts)', () => {
  const mountedWrappers: { unmount: () => void }[] = []

  function trackMount<T extends Parameters<typeof mount>[0]>(
    component: T,
    router: Awaited<ReturnType<typeof makeTestRouter>>,
  ) {
    const w = mount(component, { global: { plugins: [router] } })
    mountedWrappers.push(w)
    return w
  }

  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    while (mountedWrappers.length > 0) {
      mountedWrappers.pop()?.unmount()
    }
    resetAuthStoreForTest()
    vi.restoreAllMocks()
  })

  it('NotificationChannelsView renders 5-channel card grid, validates required fields, hides stored secrets on edit, triggers test-send, and enforces 3 roles', async () => {
    // readonly: sees masked channels, write actions gated by DisabledActionHint
    const roRouter = await makeTestRouter(readonlyUser, '/notifications/channels')
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      items: MOCK_NOTIFICATION_CHANNELS,
      pagination: PAGE_META,
    } as never)

    const roWrap = trackMount(NotificationChannelsView, roRouter)
    await flushPromises()
    expect(roWrap.find('[data-testid="page-header"]').exists()).toBe(true)
    expect(roWrap.find('[data-testid="notifications-subnav"]').exists()).toBe(true)
    expect(
      (roWrap.find('[data-testid="open-create-channel-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true)
    expect(
      (roWrap.find('[data-testid="test-channel-ch_tg"]').element as HTMLButtonElement).disabled,
    ).toBe(true)
    expect(roWrap.findAll('[data-testid="disabled-action-reason"]').length).toBeGreaterThan(0)
    roWrap.unmount()

    // super_admin: sees all 5 channels in card grid, validates required fields, edit never exposes stored token/password, test-send returns receipt
    const router = await makeTestRouter(adminUser, '/notifications/channels')
    vi.spyOn(apiClient, 'get').mockResolvedValue({
      items: MOCK_NOTIFICATION_CHANNELS,
      pagination: PAGE_META,
    } as never)
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ctok_notif_ch_1' } as never
      }
      if (path === '/api/v1/notifications/channels') {
        return {
          ...MOCK_NOTIFICATION_CHANNELS[2]!,
          id: 'ch_email_new',
          name: '新 SMTP 邮件',
        } as never
      }
      if (path === '/api/v1/notifications/channels/{id}/test') {
        return {
          id: 'deliv_test_1',
          event_id: 'evt_test_1',
          channel_id: 'ch_tg',
          category: 'system',
          severity: 'info',
          title: '测试通知发送',
          status: 'accepted',
          receipt_id: 'rcpt_test_999',
          attempt_count: 1,
          last_error: null,
          created_at: '2026-12-31T12:10:00Z',
          delivered_at: null,
        } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    const wrapper = trackMount(NotificationChannelsView, router)
    await flushPromises()

    expect(wrapper.find('[data-testid="channels-grid"]').exists()).toBe(true)
    for (const ch of MOCK_NOTIFICATION_CHANNELS) {
      expect(wrapper.find(`[data-testid="channel-row-${ch.id}"]`).exists()).toBe(true)
    }

    // Filter by pill
    await wrapper.find('[data-testid="channel-pill-discord"]').trigger('click')
    expect(wrapper.find('[data-testid="channel-row-ch_discord"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="channel-row-ch_tg"]').exists()).toBe(false)
    await wrapper.find('[data-testid="channel-pill-discord"]').trigger('click')

    // Required field validation on create
    await wrapper.find('[data-testid="open-create-channel-btn"]').trigger('click')
    expect(wrapper.find('[data-testid="channel-system-fault-checkbox"]').exists()).toBe(true)
    await wrapper.find('[data-testid="channel-kind-select"]').setValue('email')
    await wrapper.find('[data-testid="channel-name-input"]').setValue('新 SMTP 邮件')
    await wrapper.find('[data-testid="channel-submit-btn"]').trigger('submit')
    expect(wrapper.find('[data-testid="channel-form-error"]').text()).toContain('请填写必填配置项')

    // Complete required fields & submit
    await wrapper.find('[data-testid="channel-cfg-input-smtp_host"]').setValue('smtp.example.com')
    await wrapper.find('[data-testid="channel-cfg-input-username"]').setValue('bot@example.com')
    await wrapper.find('[data-testid="channel-cfg-input-password"]').setValue('smtp-secret-pass')
    await wrapper.find('[data-testid="channel-cfg-input-from_address"]').setValue('bot@example.com')
    await wrapper.find('[data-testid="channel-cfg-input-to_addresses"]').setValue('ops@example.com')
    await wrapper.find('[data-testid="channel-submit-btn"]').trigger('submit')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        '/api/v1/notifications/channels',
        expect.objectContaining({
          confirmationToken: 'ctok_notif_ch_1',
          body: expect.objectContaining({ kind: 'email', name: '新 SMTP 邮件' }),
        }),
      )
    })
    await flushPromises()

    // Edit telegram channel: stored bot_token MUST NOT appear in plain text; typing & closing wipes secret
    await wrapper.find('[data-testid="edit-channel-ch_tg"]').trigger('click')
    const botTokenInput = wrapper.find('[data-testid="channel-cfg-input-bot_token"]').element as HTMLInputElement
    expect(botTokenInput.value).toBe('')
    expect(botTokenInput.type).toBe('password')
    expect(wrapper.find('[data-testid="channel-edit-secret-notice"]').text()).toContain('永不明文回显')
    await wrapper.find('[data-testid="channel-cfg-input-bot_token"]').setValue('typed-bot-token-to-wipe')
    await wrapper.find('.cp-modal-dialog button[aria-label="关闭弹窗"]').trigger('click')
    await wrapper.find('[data-testid="edit-channel-ch_tg"]').trigger('click')
    expect((wrapper.find('[data-testid="channel-cfg-input-bot_token"]').element as HTMLInputElement).value).toBe('')
    await wrapper.find('.cp-modal-dialog button[aria-label="关闭弹窗"]').trigger('click')

    // Test-send trigger displays receipt
    await wrapper.find('[data-testid="test-channel-ch_tg"]').trigger('click')
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="channel-test-receipt"]').text()).toContain('rcpt_test_999')
    })
    wrapper.unmount()

    // member does NOT see system_fault checkbox
    const mRouter = await makeTestRouter(memberUser, '/notifications/channels')
    const mWrap = trackMount(NotificationChannelsView, mRouter)
    await flushPromises()
    await mWrap.find('[data-testid="open-create-channel-btn"]').trigger('click')
    expect(mWrap.find('[data-testid="channel-system-fault-checkbox"]').exists()).toBe(false)
    mWrap.unmount()
  })

  it('NotificationRulesView and NotificationDigestView configure event subscriptions, quiet hours, and preserve safe inputs on failure', async () => {
    const rulesRouter = await makeTestRouter(memberUser, '/notifications/rules')
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/notifications/rules') return { items: MOCK_NOTIFICATION_RULES, pagination: PAGE_META } as never
      if (path === '/api/v1/notifications/channels') return { items: MOCK_NOTIFICATION_CHANNELS, pagination: PAGE_META } as never
      if (path === '/api/v1/notifications/digest') return MOCK_NOTIFICATION_DIGEST as never
      throw new Error(`Unexpected GET ${String(path)}`)
    })
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({
      ...MOCK_NOTIFICATION_RULES[0]!,
      id: 'rule_new',
    } as never)

    const rWrap = trackMount(NotificationRulesView, rulesRouter)
    await flushPromises()
    expect(rWrap.find('[data-testid="rule-row-rule_1"]').exists()).toBe(true)

    await rWrap.find('[data-testid="open-create-rule-btn"]').trigger('click')
    await rWrap.find('[data-testid="rule-quiet-enabled-checkbox"]').setValue(true)
    await rWrap.find('[data-testid="rule-quiet-start"]').setValue('22:30')
    await rWrap.find('[data-testid="rule-quiet-end"]').setValue('06:30')
    await rWrap.find('[data-testid="rule-submit-btn"]').trigger('submit')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        '/api/v1/notifications/rules',
        expect.objectContaining({
          body: expect.objectContaining({
            quiet_hours_start: '22:30',
            quiet_hours_end: '06:30',
            urgent_bypass_quiet_hours: true,
          }),
        }),
      )
    })
    rWrap.unmount()

    // Digest view: preserves safe inputs on save failure, then succeeds on retry
    const digestRouter = await makeTestRouter(memberUser, '/notifications/digest')
    const putSpy = vi
      .spyOn(apiClient, 'put')
      .mockRejectedValueOnce(
        new ApiError({
          status: 500,
          code: 'DIGEST_SAVE_FAILED',
          message: '保存摘要配置失败',
          requestId: 'req_digest_err',
          retryable: true,
        }),
      )
      .mockResolvedValueOnce({
        ...MOCK_NOTIFICATION_DIGEST,
        send_time_local: '08:30',
        timezone: 'UTC',
      } as never)

    const dWrap = trackMount(NotificationDigestView, digestRouter)
    await flushPromises()
    await dWrap.find('[data-testid="digest-time-input"]').setValue('08:30')
    await dWrap.find('[data-testid="digest-timezone-select"]').setValue('UTC')
    await dWrap.find('[data-testid="digest-save-btn"]').trigger('submit')
    await flushPromises()

    // Safe user inputs remain intact after API failure
    expect(dWrap.find('[data-testid="global-error-banner"]').exists()).toBe(true)
    expect((dWrap.find('[data-testid="digest-time-input"]').element as HTMLInputElement).value).toBe('08:30')
    expect((dWrap.find('[data-testid="digest-timezone-select"]').element as HTMLSelectElement).value).toBe('UTC')

    await dWrap.find('[data-testid="digest-save-btn"]').trigger('submit')
    await vi.waitFor(() => {
      expect(putSpy).toHaveBeenCalledTimes(2)
      expect(dWrap.find('[data-testid="digest-notice"]').text()).toContain('08:30 (UTC)')
    })
    dWrap.unmount()
  })

  it('NotificationHistoryView displays expandable masked failure reasons, double-click guarded resend, unsubscribe, and readonly gating', async () => {
    const roRouter = await makeTestRouter(readonlyUser, '/notifications/history')
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/notifications/history') return { items: MOCK_NOTIFICATION_HISTORY, pagination: PAGE_META } as never
      if (path === '/api/v1/notifications/channels') return { items: MOCK_NOTIFICATION_CHANNELS, pagination: PAGE_META } as never
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const roWrap = trackMount(NotificationHistoryView, roRouter)
    await flushPromises()
    expect(roWrap.find('[data-testid="stat-sent"]').text()).toBe('1')
    expect(roWrap.find('[data-testid="stat-deferred"]').text()).toBe('1')
    expect(roWrap.find('[data-testid="stat-failed"]').text()).toBe('1')

    // Secrets in title/error must be redacted
    expect(roWrap.text()).not.toContain('SECRET_TOKEN_SHOULD_REDACT')
    expect(roWrap.text()).not.toContain('secret_jwt_token')
    expect(roWrap.text()).toContain('[REDACTED_BOT_TOKEN]')

    // Expandable drawer displays redacted failure reason
    await roWrap.find('[data-testid="expand-history-deliv_3"]').trigger('click')
    expect(roWrap.find('[data-testid="history-expanded-deliv_3"]').text()).toContain('Bearer [REDACTED]')
    expect(roWrap.find('[data-testid="history-expanded-deliv_3"]').text()).not.toContain('secret_jwt_token')

    // readonly resend is disabled with DisabledActionHint
    expect(
      (roWrap.find('[data-testid="resend-history-deliv_3"]').element as HTMLButtonElement).disabled,
    ).toBe(true)

    // Filter by severity critical
    await roWrap.find('[data-testid="history-severity-filter"]').setValue('critical')
    expect(roWrap.find('[data-testid="history-row-deliv_3"]').exists()).toBe(true)
    expect(roWrap.find('[data-testid="history-row-deliv_1"]').exists()).toBe(false)
    roWrap.unmount()

    // member: acknowledge, double-click guarded resend, and unsubscribe
    const mRouter = await makeTestRouter(memberUser, '/notifications/history')
    let resolveResend!: (val: unknown) => void
    const resendPromise = new Promise((resolve) => {
      resolveResend = resolve
    })
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/notifications/history/{id}/resend') {
        return resendPromise as never
      }
      if (path === '/api/v1/notifications/unsubscribe') {
        return { unsubscribed: true } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    const mWrap = trackMount(NotificationHistoryView, mRouter)
    await flushPromises()

    await mWrap.find('[data-testid="ack-history-deliv_3"]').trigger('click')
    expect(mWrap.find('[data-testid="history-row-deliv_3"]').text()).toContain('已确认知悉')

    // Rapid double click triggers only one resend request
    await mWrap.find('[data-testid="resend-history-deliv_3"]').trigger('click')
    await mWrap.find('[data-testid="resend-history-deliv_3"]').trigger('click')
    expect(postSpy).toHaveBeenCalledTimes(1)

    resolveResend({
      status: 'queued',
      status_url: '/api/v1/notifications/history/deliv_3',
    })
    await flushPromises()
    expect(mWrap.find('[data-testid="history-notice"]').text()).toContain('重新加入发件箱队列')

    // Unsubscribe validation and submission
    await mWrap.find('[data-testid="open-unsubscribe-btn"]').trigger('click')
    await mWrap.find('[data-testid="unsub-token-input"]').setValue('short')
    await mWrap.find('[data-testid="unsub-submit-btn"]').trigger('submit')
    expect(mWrap.find('[data-testid="unsub-error"]').text()).toContain('至少为 16 个字符')

    await mWrap.find('[data-testid="unsub-token-input"]').setValue('unsub_token_1234567890')
    await mWrap.find('[data-testid="unsub-submit-btn"]').trigger('submit')
    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith('/api/v1/notifications/unsubscribe', {
        body: { token: 'unsub_token_1234567890' },
      })
    })
    mWrap.unmount()
  })

  it('NotificationHistoryView clears unsubscribe token and error on modal close, cancel, and unmount (D-02)', async () => {
    const router = await makeTestRouter(memberUser, '/notifications/history')
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/notifications/history') {
        return { items: MOCK_NOTIFICATION_HISTORY, pagination: PAGE_META } as never
      }
      if (path === '/api/v1/notifications/channels') {
        return { items: MOCK_NOTIFICATION_CHANNELS, pagination: PAGE_META } as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const wrapper = trackMount(NotificationHistoryView, router)
    await flushPromises()

    // 1. Trigger validation error & close via modal close button -> token & error cleared
    await wrapper.find('[data-testid="open-unsubscribe-btn"]').trigger('click')
    await wrapper.find('[data-testid="unsub-token-input"]').setValue('short_tok')
    await wrapper.find('[data-testid="unsub-submit-btn"]').trigger('submit')
    expect(wrapper.find('[data-testid="unsub-error"]').exists()).toBe(true)

    await wrapper.find('.cp-modal-dialog button[aria-label="关闭弹窗"]').trigger('click')
    await wrapper.find('[data-testid="open-unsubscribe-btn"]').trigger('click')
    expect((wrapper.find('[data-testid="unsub-token-input"]').element as HTMLInputElement).value).toBe('')
    expect(wrapper.find('[data-testid="unsub-error"]').exists()).toBe(false)

    // 2. Type secret token & click Cancel button -> token & error cleared
    await wrapper.find('[data-testid="unsub-token-input"]').setValue('sensitive_unsub_token_9999')
    await wrapper.find('[data-testid="unsub-cancel-btn"]').trigger('click')
    await wrapper.find('[data-testid="open-unsubscribe-btn"]').trigger('click')
    expect((wrapper.find('[data-testid="unsub-token-input"]').element as HTMLInputElement).value).toBe('')
    expect(wrapper.find('[data-testid="unsub-error"]').exists()).toBe(false)

    // 3. Type secret token & unmount -> onBeforeUnmount wipes token cleanly
    await wrapper.find('[data-testid="unsub-token-input"]').setValue('unmount_wipe_token_123456')
    const vmState = wrapper.vm as unknown as {
      $: { setupState: { unsubForm: { token: string }; unsubError: string } }
    }
    wrapper.unmount()
    expect(vmState.$.setupState.unsubForm.token).toBe('')
    expect(vmState.$.setupState.unsubError).toBe('')
  })
})
