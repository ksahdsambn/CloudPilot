import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient, type UserProfile } from '@/api/client'
import { routes } from '@/router'
import {
  closeReauthModal,
  resetAuthStoreForTest,
  setAuthenticatedUser,
  setReauthenticatedUntil,
  useAuthStore,
} from '@/shell/authStore'
import DnsProvidersView from '../views/DnsProvidersView.vue'
import DnsZonesView from '../views/DnsZonesView.vue'
import DnsBindingsView from '../views/DnsBindingsView.vue'
import DnsBindingDetailView from '../views/DnsBindingDetailView.vue'
import {
  MOCK_DNS_BINDINGS,
  MOCK_DNS_DIFF_CONFLICT,
  MOCK_DNS_PROVIDERS,
  MOCK_DNS_ZONE_GRANTS,
  MOCK_DNS_ZONES,
  MOCK_INSTANCES,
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

const adminUser: UserProfile = {
  ...MOCK_USERS[0]!,
  reauthenticated_until: new Date(Date.now() + 240_000).toISOString(),
}
const memberUser: UserProfile = { ...MOCK_USERS[1]! }
const readonlyUser: UserProfile = { ...MOCK_USERS[2]! }

const PAGE_META = { limit: 100, has_more: false, sort_by: 'name', sort_dir: 'asc' as const }

describe('DNS Integrations Views (Providers, Zones/Grants, Bindings, Diff/Conflicts)', () => {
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

  it('DnsProvidersView covers all 5 adapters, masks secrets on edit, enforces 3-role controls, and sends X-Confirmation-Token', async () => {
    // member & readonly cannot create/edit/see masked secrets
    for (const roleUser of [memberUser, readonlyUser]) {
      const roleRouter = await makeTestRouter(roleUser, '/dns/providers')
      vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
        items: MOCK_DNS_PROVIDERS,
        pagination: PAGE_META,
      } as never)

      const w = trackMount(DnsProvidersView, roleRouter)
      await flushPromises()
      expect(
        (w.find('[data-testid="open-create-dns-provider-btn"]').element as HTMLButtonElement).disabled,
      ).toBe(true)
      expect(w.find('[data-testid="disabled-action-reason"]').exists()).toBe(true)
      expect(w.text()).not.toContain('••••cf99')
      w.unmount()
    }

    // super_admin: sees all 5 providers, creates custom_webhook with confirmationToken, edits without exposing plaintext secrets, tests connection
    const router = await makeTestRouter(adminUser, '/dns/providers')
    vi.spyOn(apiClient, 'get').mockResolvedValue({
      items: MOCK_DNS_PROVIDERS,
      pagination: PAGE_META,
    } as never)

    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ctok_dns_prov_1' } as never
      }
      if (path === '/api/v1/dns/providers') {
        return {
          id: 'dns_prov_new',
          name: '新 Custom Webhook',
          kind: 'custom_webhook',
          enabled: true,
          endpoint_url: 'https://hook.example.com/dns',
          masked_config: { signing_secret: '••••••••' },
          last_tested_at: null,
          last_test_ok: null,
        } as never
      }
      if (path === '/api/v1/dns/providers/{id}/test') {
        return { ok: true, error: null } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    const patchSpy = vi.spyOn(apiClient, 'patch').mockResolvedValue({
      ...MOCK_DNS_PROVIDERS[0]!,
      name: 'Cloudflare 主力区-已更新',
    } as never)

    const wrapper = trackMount(DnsProvidersView, router)
    await flushPromises()

    // All 5 provider kinds rendered
    for (const p of MOCK_DNS_PROVIDERS) {
      expect(wrapper.find(`[data-testid="dns-provider-row-${p.id}"]`).exists()).toBe(true)
    }

    // Filter by alidns / dnspod / route53
    await wrapper.find('[data-testid="dns-provider-kind-filter"]').setValue('dnspod')
    expect(wrapper.find('[data-testid="dns-provider-row-dns_prov_dnspod"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="dns-provider-row-dns_prov_cf"]').exists()).toBe(false)
    await wrapper.find('[data-testid="dns-provider-kind-filter"]').setValue('')

    // Create custom_webhook provider (reauth + confirmation token)
    await wrapper.find('[data-testid="open-create-dns-provider-btn"]').trigger('click')
    await wrapper.find('[data-testid="dns-provider-kind-select"]').setValue('custom_webhook')
    await wrapper.find('[data-testid="dns-provider-name-input"]').setValue('新 Custom Webhook')
    await wrapper.find('[data-testid="dns-provider-endpoint-input"]').setValue('https://hook.example.com/dns')
    await wrapper.find('[data-testid="dns-cred-input-signing_secret"]').setValue('super-secret-hmac')
    await wrapper.find('form').trigger('submit')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        '/api/v1/dns/providers',
        expect.objectContaining({ confirmationToken: 'ctok_dns_prov_1' }),
      )
    })
    await flushPromises()

    // Edit Cloudflare provider: secret input MUST start empty (never plain text or prefilled)
    await wrapper.find('[data-testid="edit-dns-provider-dns_prov_cf"]').trigger('click')
    const tokenInput = wrapper.find('[data-testid="dns-cred-input-api_token"]').element as HTMLInputElement
    expect(tokenInput.value).toBe('')
    expect(tokenInput.type).toBe('password')
    expect(wrapper.find('[data-testid="dns-provider-edit-secret-notice"]').text()).toContain('••••cf99')
    await wrapper.find('[data-testid="dns-provider-name-input"]').setValue('Cloudflare 主力区-已更新')
    await wrapper.find('form').trigger('submit')

    await vi.waitFor(() => {
      expect(patchSpy).toHaveBeenCalledWith(
        '/api/v1/dns/providers/{id}',
        expect.objectContaining({ confirmationToken: 'ctok_dns_prov_1' }),
      )
    })
    await flushPromises()

    // Test connection
    await wrapper.find('[data-testid="test-dns-provider-dns_prov_cf"]').trigger('click')
    await vi.waitFor(() => {
      expect(wrapper.find('[data-testid="dns-providers-notice"]').text()).toContain('连接测试成功')
    })

    wrapper.unmount()
  })

  it('DnsZonesView supports super_admin zone grants with confirmation token and clean read-only view for member/readonly', async () => {
    // member / readonly view granted zones cleanly with DisabledActionHint on create
    for (const roleUser of [memberUser, readonlyUser]) {
      const roleRouter = await makeTestRouter(roleUser, '/dns/zones')
      vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
        if (path === '/api/v1/dns/zones') return { items: MOCK_DNS_ZONES, pagination: PAGE_META } as never
        if (path === '/api/v1/dns/providers') return { items: MOCK_DNS_PROVIDERS, pagination: PAGE_META } as never
        throw new Error(`Unexpected GET ${String(path)}`)
      })

      const w = trackMount(DnsZonesView, roleRouter)
      await flushPromises()
      expect(w.find('[data-testid="dns-zone-row-zone_1"]').exists()).toBe(true)
      expect(w.find('[data-testid="manage-zone-grants-zone_1"]').exists()).toBe(false)
      expect(
        (w.find('[data-testid="open-create-dns-zone-btn"]').element as HTMLButtonElement).disabled,
      ).toBe(true)
      expect(w.find('[data-testid="disabled-action-reason"]').exists()).toBe(true)
      w.unmount()
    }

    // super_admin manages per-user zone grants with confirmation token
    const router = await makeTestRouter(adminUser, '/dns/zones')
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/dns/zones') return { items: MOCK_DNS_ZONES, pagination: PAGE_META } as never
      if (path === '/api/v1/dns/providers') return { items: MOCK_DNS_PROVIDERS, pagination: PAGE_META } as never
      if (path === '/api/v1/users') return { items: MOCK_USERS, pagination: PAGE_META } as never
      if (path === '/api/v1/dns/zones/{id}/grants') return MOCK_DNS_ZONE_GRANTS as never
      throw new Error(`Unexpected GET ${String(path)}`)
    })
    vi.spyOn(apiClient, 'post').mockResolvedValue({ confirmation_token: 'ctok_grant_1' } as never)
    const putSpy = vi.spyOn(apiClient, 'put').mockResolvedValue({
      zone_id: 'zone_1',
      user_id: 'usr_member_1',
      allowed_suffixes: ['.sg', '.jp'],
      max_records: 8,
      allowed_operations: ['create', 'update', 'delete'],
    } as never)

    const wrapper = trackMount(DnsZonesView, router)
    await flushPromises()
    await wrapper.find('[data-testid="manage-zone-grants-zone_1"]').trigger('click')
    await flushPromises()

    expect(wrapper.find('[data-testid="zone-grant-row-usr_member_1"]').exists()).toBe(true)
    await wrapper.find('[data-testid="grant-user-select"]').setValue('usr_member_1')
    await wrapper.find('[data-testid="grant-suffixes-input"]').setValue('.sg, .jp')
    await wrapper.find('[data-testid="grant-max-records-input"]').setValue('8')
    await wrapper.find('[data-testid="grant-submit-btn"]').trigger('submit')

    await vi.waitFor(() => {
      expect(putSpy).toHaveBeenCalledWith(
        '/api/v1/dns/zones/{id}/grants/{user_id}',
        expect.objectContaining({
          confirmationToken: 'ctok_grant_1',
          params: { path: { id: 'zone_1', user_id: 'usr_member_1' } },
        }),
      )
    })

    wrapper.unmount()
  })

  it('DnsBindingsView and DnsBindingDetailView render dual-stack A/AAAA statuses, conflict alerts, sync & resolution, and readonly DisabledActionHint', async () => {
    // readonly: sees bindings & conflict banner, all write buttons disabled with DisabledActionHint
    const roRouter = await makeTestRouter(readonlyUser, '/dns/bindings')
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/dns/bindings') return { items: MOCK_DNS_BINDINGS, pagination: PAGE_META } as never
      if (path === '/api/v1/dns/zones') return { items: MOCK_DNS_ZONES, pagination: PAGE_META } as never
      if (path === '/api/v1/instances') return { items: MOCK_INSTANCES, pagination: PAGE_META } as never
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const roWrap = trackMount(DnsBindingsView, roRouter)
    await flushPromises()
    expect(roWrap.find('[data-testid="dns-conflicts-warning-banner"]').exists()).toBe(true)
    expect(
      (roWrap.find('[data-testid="open-create-dns-binding-btn"]').element as HTMLButtonElement).disabled,
    ).toBe(true)
    expect(
      (roWrap.find('[data-testid="sync-dns-binding-bind_1"]').element as HTMLButtonElement).disabled,
    ).toBe(true)
    expect(roWrap.findAll('[data-testid="disabled-action-reason"]').length).toBeGreaterThan(0)
    roWrap.unmount()

    // member: creates binding, triggers sync, resolves conflict on detail view
    const mRouter = await makeTestRouter(memberUser, '/dns/bindings')
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (path === '/api/v1/dns/bindings') {
        return {
          ...MOCK_DNS_BINDINGS[0]!,
          id: 'bind_new',
          fqdn: 'app.sg.edge.example.com',
        } as never
      }
      if (path === '/api/v1/dns/bindings/{id}/sync') {
        return { status: 'queued', status_url: '/api/v1/jobs/job_1', job_id: 'job_1' } as never
      }
      if (path === '/api/v1/dns/bindings/{id}/resolve-conflict') {
        return { status: 'queued', status_url: '/api/v1/jobs/job_2', job_id: 'job_2' } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    const mWrap = trackMount(DnsBindingsView, mRouter)
    await flushPromises()
    await mWrap.find('[data-testid="open-create-dns-binding-btn"]').trigger('click')
    await mWrap.find('[data-testid="binding-fqdn-input"]').setValue('app.sg')
    await mWrap.find('[data-testid="binding-submit-btn"]').trigger('submit')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        '/api/v1/dns/bindings',
        expect.objectContaining({
          body: expect.objectContaining({
            fqdn: 'app.sg.edge.example.com',
            record_mode: 'dualstack',
          }),
        }),
      )
    })

    await mWrap.find('[data-testid="sync-dns-binding-bind_1"]').trigger('click')
    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith('/api/v1/dns/bindings/{id}/sync', {
        params: { path: { id: 'bind_1' } },
      })
    })
    mWrap.unmount()

    // Detail view conflict inspection & resolution
    const detailRouter = await makeTestRouter(memberUser, '/dns/bindings/bind_2')
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/dns/bindings/{id}') return MOCK_DNS_BINDINGS[1]! as never
      if (path === '/api/v1/dns/bindings/{id}/diff') return MOCK_DNS_DIFF_CONFLICT as never
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    const dWrap = trackMount(DnsBindingDetailView, detailRouter)
    await flushPromises()
    expect(dWrap.find('[data-testid="dns-detail-conflict-alert"]').text()).toContain('198.51.100.88')
    expect(dWrap.find('[data-testid="diff-record-row-A"]').exists()).toBe(true)
    expect(dWrap.find('[data-testid="diff-record-row-AAAA"]').exists()).toBe(true)

    await dWrap.find('[data-testid="conflict-resolution-select"]').setValue('mark_succeeded')
    await dWrap.find('[data-testid="conflict-note-input"]').setValue('已核实并覆盖旧主机记录')
    await dWrap.find('[data-testid="resolve-conflict-submit-btn"]').trigger('submit')

    await vi.waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith(
        '/api/v1/dns/bindings/{id}/resolve-conflict',
        expect.objectContaining({
          params: { path: { id: 'bind_2' } },
          body: { resolution: 'mark_succeeded', note: '已核实并覆盖旧主机记录' },
        }),
      )
    })
    dWrap.unmount()
  })

  it('DnsProvidersView opens reauth modal when trigger-reauth-btn is clicked during non-reauthenticated delete flow', async () => {
    const staleAdmin: UserProfile = {
      ...MOCK_USERS[0]!,
      reauthenticated_until: null,
    }
    const router = await makeTestRouter(staleAdmin, '/dns/providers')
    vi.spyOn(apiClient, 'get').mockResolvedValueOnce({
      items: MOCK_DNS_PROVIDERS,
      pagination: PAGE_META,
    } as never)
    vi.spyOn(apiClient, 'post').mockResolvedValueOnce({ confirmation_token: 'ctok_del_prov_1' } as never)
    const deleteSpy = vi.spyOn(apiClient, 'delete').mockResolvedValueOnce({ deleted: true } as never)

    const wrapper = trackMount(DnsProvidersView, router)
    await flushPromises()

    await wrapper.find('[data-testid="delete-dns-provider-dns_prov_cf"]').trigger('click')
    expect(wrapper.find('[data-testid="reauth-required-notice"]').exists()).toBe(true)
    const confirmBtn = wrapper.find('[data-testid="confirm-danger-btn"]').element as HTMLButtonElement
    expect(confirmBtn.disabled).toBe(true)

    await wrapper.find('[data-testid="trigger-reauth-btn"]').trigger('click')
    const auth = useAuthStore()
    expect(auth.state.reauthModalOpen).toBe(true)
    expect(auth.state.reauthActionLabel).toContain('Cloudflare 主力区')

    setReauthenticatedUntil(new Date(Date.now() + 240_000).toISOString())
    closeReauthModal(true)
    await flushPromises()

    expect(wrapper.find('[data-testid="reauth-required-notice"]').exists()).toBe(false)
    await wrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')

    await vi.waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledWith(
        '/api/v1/dns/providers/{id}',
        expect.objectContaining({
          params: { path: { id: 'dns_prov_cf' } },
          confirmationToken: 'ctok_del_prov_1',
        }),
      )
    })

    wrapper.unmount()
  })
})
