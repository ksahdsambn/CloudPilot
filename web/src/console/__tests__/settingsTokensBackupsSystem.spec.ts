import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import SettingsPreferencesView from '../views/SettingsPreferencesView.vue'
import ApiTokensView from '../views/ApiTokensView.vue'
import BackupsView from '../views/BackupsView.vue'
import SystemInfoView from '../views/SystemInfoView.vue'
import { adminUser, memberUser, readonlyUser } from './fixtures'

function makeTestRouter(initialPath = '/settings') {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  void router.push(initialPath)
  return router
}

describe('Settings, API Tokens, Backups & System Info Views', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
  })

  it('SettingsPreferencesView updates IANA timezone/locale and changes password for member/readonly', async () => {
    setAuthenticatedUser(readonlyUser)
    const router = makeTestRouter('/settings')
    await router.isReady()

    vi.spyOn(apiClient, 'get').mockResolvedValueOnce(readonlyUser as never)
    const patchSpy = vi.spyOn(apiClient, 'patch').mockResolvedValueOnce({
      ...readonlyUser,
      display_name: 'Bob Updated',
      timezone: 'Asia/Tokyo',
      locale: 'en-US',
    } as never)
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValueOnce({ ok: true } as never)

    const wrapper = mount(SettingsPreferencesView, { global: { plugins: [router] } })
    await flushPromises()

    // Invalid custom IANA timezone rejected client-side
    await wrapper.find('[data-testid="pref-timezone-select"]').setValue('__custom__')
    await wrapper.find('[data-testid="pref-custom-timezone-input"]').setValue('Invalid/MarsZone')
    await wrapper.find('[data-testid="prefs-form"]').trigger('submit')
    await flushPromises()
    expect(wrapper.find('[data-testid="prefs-validation-error"]').text()).toContain('IANA')
    expect(patchSpy).not.toHaveBeenCalled()

    await wrapper.find('[data-testid="pref-display-name-input"]').setValue('Bob Updated')
    await wrapper.find('[data-testid="pref-timezone-select"]').setValue('Asia/Tokyo')
    await wrapper.find('[data-testid="pref-locale-select"]').setValue('en-US')
    await wrapper.find('[data-testid="prefs-form"]').trigger('submit')
    await flushPromises()
    expect(patchSpy).toHaveBeenCalledWith('/api/v1/auth/me/preferences', {
      body: {
        display_name: 'Bob Updated',
        timezone: 'Asia/Tokyo',
        locale: 'en-US',
      },
    })

    await wrapper.find('[data-testid="pw-current-input"]').setValue('OldPass!123456')
    await wrapper.find('[data-testid="pw-new-input"]').setValue('NewStrongPass!2026')
    await wrapper.find('[data-testid="pw-confirm-input"]').setValue('NewStrongPass!2026')
    await wrapper.find('[data-testid="password-form"]').trigger('submit')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith('/api/v1/auth/me/password', {
      body: {
        current_password: 'OldPass!123456',
        new_password: 'NewStrongPass!2026',
      },
    })
    wrapper.unmount()
  })

  it('ApiTokensView enforces role-based scope capping and one-time plaintext secret reveal on create & rotate', async () => {
    const router = makeTestRouter('/settings/tokens')
    await router.isReady()

    const existingToken = {
      id: 'tok_1',
      name: 'ci-reader',
      prefix: 'cp_tok_abc1',
      scopes: ['read'],
      rate_limit_per_min: 120,
      expires_at: '2027-02-01T00:00:00Z',
      last_used_at: null,
      revoked: false,
      created_at: '2026-12-31T00:00:00Z',
    }

    // 1. readonly: write & admin scopes must be disabled
    setAuthenticatedUser(readonlyUser)
    vi.spyOn(apiClient, 'get').mockResolvedValue({
      items: [existingToken],
      pagination: { limit: 50, has_more: false, next_cursor: null, sort_by: 'created_at', sort_dir: 'desc' },
    } as never)

    const roWrapper = mount(ApiTokensView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roWrapper.find('[data-testid="token-readonly-cap-notice"]').exists()).toBe(true)
    expect((roWrapper.find('[data-testid="scope-checkbox-read"]').element as HTMLInputElement).disabled).toBe(false)
    expect((roWrapper.find('[data-testid="scope-checkbox-write"]').element as HTMLInputElement).disabled).toBe(true)
    expect((roWrapper.find('[data-testid="scope-checkbox-admin"]').element as HTMLInputElement).disabled).toBe(true)
    roWrapper.unmount()

    // 2. member: member_write enabled, super_admin disabled
    setAuthenticatedUser(memberUser)
    const mWrapper = mount(ApiTokensView, { global: { plugins: [router] } })
    await flushPromises()
    expect((mWrapper.find('[data-testid="scope-checkbox-instances:write"]').element as HTMLInputElement).disabled).toBe(false)
    expect((mWrapper.find('[data-testid="scope-checkbox-backups:write"]').element as HTMLInputElement).disabled).toBe(true)
    expect((mWrapper.find('[data-testid="scope-checkbox-admin"]').element as HTMLInputElement).disabled).toBe(true)

    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/api-tokens') {
        return {
          token: { ...existingToken, id: 'tok_2', name: 'member-script', scopes: ['read', 'instances:write'] },
          plaintext_secret: 'cp_pat_one_time_secret_xyz',
        } as never
      }
      if (path === '/api/v1/api-tokens/{id}/rotate') {
        return {
          token: { ...existingToken, prefix: 'cp_tok_rot9' },
          plaintext_secret: 'cp_pat_rotated_secret_999',
        } as never
      }
      if (path === '/api/v1/api-tokens/{id}/revoke') {
        return { ...existingToken, revoked: true } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    await mWrapper.find('[data-testid="token-name-input"]').setValue('member-script')
    await mWrapper.find('[data-testid="scope-checkbox-instances:write"]').setValue(true)
    await mWrapper.find('[data-testid="create-token-form"]').trigger('submit')
    await flushPromises()

    // One-time reveal modal shows secret once and clears on close
    expect(mWrapper.find('[data-testid="token-reveal-modal"]').exists()).toBe(true)
    expect(mWrapper.find('[data-testid="token-plaintext-secret"]').text()).toBe('cp_pat_one_time_secret_xyz')
    await mWrapper.find('[data-testid="token-reveal-close-btn"]').trigger('click')
    expect(mWrapper.find('[data-testid="token-reveal-modal"]').exists()).toBe(false)

    // Rotate also shows one-time secret
    await mWrapper.find('[data-testid="token-rotate-tok_1"]').trigger('click')
    await flushPromises()
    expect(mWrapper.find('[data-testid="token-plaintext-secret"]').text()).toBe('cp_pat_rotated_secret_999')
    await mWrapper.find('[data-testid="token-reveal-close-btn"]').trigger('click')

    // Revoke via ConfirmDangerModal
    await mWrapper.find('[data-testid="token-revoke-tok_1"]').trigger('click')
    await flushPromises()
    await mWrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith('/api/v1/api-tokens/{id}/revoke', {
      params: { path: { id: 'tok_1' } },
    })
    mWrapper.unmount()
  })

  it('BackupsView restricts non-admin and executes maintenance + confirmation-token restore + reconciliation for super_admin', async () => {
    const router = makeTestRouter('/settings/backups')
    await router.isReady()

    // Member blocked before any API calls
    setAuthenticatedUser(memberUser)
    const getSpy = vi.spyOn(apiClient, 'get')
    const mWrapper = mount(BackupsView, { global: { plugins: [router] } })
    await flushPromises()
    expect(mWrapper.find('[data-testid="admin-only-guard"]').exists()).toBe(true)
    expect(getSpy).not.toHaveBeenCalled()
    mWrapper.unmount()

    // super_admin restore flow
    setAuthenticatedUser(adminUser)
    let maintEnabled = false
    getSpy.mockImplementation(async (path) => {
      if (path === '/api/v1/system/backups') {
        return {
          items: [
            {
              id: 'bkp_1',
              status: 'verified',
              encrypted: true,
              size_bytes: 10485760,
              manifest_sha256: 'abc123def4567890abc123def4567890',
              schema_version: '20261231_v1',
              storage_target: 'local://bkp_1.enc',
              verified_at: '2026-12-31T10:00:00Z',
              created_at: '2026-12-31T09:00:00Z',
            },
          ],
          pagination: { limit: 50, has_more: false, next_cursor: null, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/system/backups/schedule') {
        return { enabled: true, cron_expr: '0 2 * * *', retain_count: 7, external_storage_uri: null } as never
      }
      if (path === '/api/v1/system/maintenance') {
        return { enabled: maintEnabled, reason: null, updated_at: '2026-12-31T10:00:00Z' } as never
      }
      if (path === '/api/v1/system/reconciliation') {
        return {
          mutations_paused: true,
          pause_reason: 'Post-restore reconciliation pending',
          frozen_grants_count: 2,
          unknown_jobs_count: 1,
          reconciling_countdowns_count: 0,
          updated_at: '2026-12-31T10:00:00Z',
        } as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/confirmations') {
        return {
          confirmation_token: 'conf_tok_single_use',
          expires_at: new Date(Date.now() + 300_000).toISOString(),
          single_use: true,
        } as never
      }
      if (path === '/api/v1/system/maintenance') {
        maintEnabled = true
        return { enabled: true, reason: null, updated_at: '2026-12-31T12:00:00Z' } as never
      }
      if (path === '/api/v1/system/backups/{id}/restore') {
        return { job_id: 'job_restore_1', status: 'queued', status_url: '/api/v1/jobs/job_restore_1' } as never
      }
      if (path === '/api/v1/system/reconciliation/resume-mutations') {
        return {
          mutations_paused: false,
          frozen_grants_count: 0,
          unknown_jobs_count: 0,
          reconciling_countdowns_count: 0,
          updated_at: '2026-12-31T12:05:00Z',
        } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    const aWrapper = mount(BackupsView, { global: { plugins: [router] } })
    await flushPromises()

    await aWrapper.find('[data-testid="backup-restore-bkp_1"]').trigger('click')
    await flushPromises()
    expect(aWrapper.find('[data-testid="restore-modal"]').exists()).toBe(true)
    expect((aWrapper.find('[data-testid="restore-submit-btn"]').element as HTMLButtonElement).disabled).toBe(true)

    // Enable maintenance mode first, then type RESTORE
    await aWrapper.find('[data-testid="restore-enable-maint-btn"]').trigger('click')
    await flushPromises()
    await aWrapper.find('[data-testid="restore-confirm-input"]').setValue('RESTORE')
    await flushPromises()
    expect((aWrapper.find('[data-testid="restore-submit-btn"]').element as HTMLButtonElement).disabled).toBe(false)

    await aWrapper.find('[data-testid="restore-submit-btn"]').trigger('click')
    await flushPromises()

    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/auth/confirmations',
      expect.objectContaining({
        body: expect.objectContaining({
          action: 'system.backup.restore',
          resources: [{ resource_type: 'backup', resource_id: 'bkp_1', generation: 1 }],
        }),
      }),
    )
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/system/backups/{id}/restore',
      expect.objectContaining({
        params: { path: { id: 'bkp_1' } },
        confirmationToken: 'conf_tok_single_use',
      }),
    )

    // Resume mutations
    await aWrapper.find('[data-testid="reconcile-resume-btn"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/system/reconciliation/resume-mutations',
      expect.objectContaining({ confirmationToken: 'conf_tok_single_use' }),
    )
    aWrapper.unmount()
  })

  it('SystemInfoView shows version/health to readonly without admin calls, and blocks 169.254.169.254 in egress allowlist', async () => {
    const router = makeTestRouter('/settings/system')
    await router.isReady()

    // 1. readonly: only calls /system/info, /health/live, /health/ready
    setAuthenticatedUser(readonlyUser)
    const getSpy = vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/system/info') {
        return {
          version: '1.0.0',
          git_commit: 'fd91a81',
          arch: 'x86_64',
          bootstrapped: true,
          maintenance_mode: false,
          uptime_seconds: 3665,
          dns_enabled: true,
          notifications_enabled: true,
        } as never
      }
      if (path === '/api/v1/system/health/live' || path === '/api/v1/system/health/ready') {
        return { status: 'ok', bootstrapped: true, checks: { postgres: 'ok' } } as never
      }
      if (path === '/api/v1/system/metrics') return { rss_bytes: 102400 } as never
      if (path === '/api/v1/system/maintenance') {
        return { enabled: false, reason: null, updated_at: '2026-12-31T10:00:00Z' } as never
      }
      if (path === '/api/v1/system/reconciliation') {
        return {
          mutations_paused: false,
          frozen_grants_count: 0,
          unknown_jobs_count: 0,
          reconciling_countdowns_count: 0,
          updated_at: '2026-12-31T10:00:00Z',
        } as never
      }
      if (path === '/api/v1/system/egress-allowlist') {
        return { allowed_cidrs: ['10.10.0.0/16'], block_cloud_metadata: true } as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const roWrapper = mount(SystemInfoView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roWrapper.find('[data-testid="system-version-card"]').text()).toContain('fd91a81')
    expect(roWrapper.find('[data-testid="system-admin-controls"]').exists()).toBe(false)
    expect(getSpy).toHaveBeenCalledTimes(3)
    roWrapper.unmount()

    // 2. super_admin: egress allowlist rejects 169.254.169.254 and saves valid CIDR
    setAuthenticatedUser(adminUser)
    const putSpy = vi.spyOn(apiClient, 'put').mockResolvedValueOnce({
      allowed_cidrs: ['10.10.0.0/16', '192.168.50.0/24'],
      block_cloud_metadata: true,
    } as never)

    const aWrapper = mount(SystemInfoView, { global: { plugins: [router] } })
    await flushPromises()
    expect(aWrapper.find('[data-testid="system-admin-controls"]').exists()).toBe(true)

    await aWrapper.find('[data-testid="egress-cidr-input"]').setValue('169.254.169.254/32')
    await aWrapper.find('[data-testid="egress-add-btn"]').trigger('click')
    expect(aWrapper.find('[data-testid="system-validation-error"]').text()).toContain('169.254.169.254')

    await aWrapper.find('[data-testid="egress-cidr-input"]').setValue('192.168.50.0/24')
    await aWrapper.find('[data-testid="egress-add-btn"]').trigger('click')
    await aWrapper.find('[data-testid="egress-save-btn"]').trigger('click')
    await flushPromises()

    expect(putSpy).toHaveBeenCalledWith('/api/v1/system/egress-allowlist', {
      body: {
        allowed_cidrs: ['10.10.0.0/16', '192.168.50.0/24'],
        block_cloud_metadata: true,
      },
    })
    aWrapper.unmount()
  })
})
