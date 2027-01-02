import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient, type UserProfile } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import InstanceCard from '../components/InstanceCard.vue'
import InstancesView from '../views/InstancesView.vue'
import InstanceCreateView from '../views/InstanceCreateView.vue'
import InstanceDetailView from '../views/InstanceDetailView.vue'
import {
  MOCK_ACCOUNTS,
  MOCK_BLUEPRINTS,
  MOCK_BREAKER_LOCKS,
  MOCK_BUNDLES,
  MOCK_COMPUTE_USERS,
  MOCK_COUNTDOWNS,
  MOCK_DISKS,
  MOCK_FIREWALL_TEMPLATES,
  MOCK_INSTANCE_DETAIL,
  MOCK_INSTANCES,
  MOCK_QUOTA,
  MOCK_REGIONS,
  MOCK_SNAPSHOTS,
  MOCK_SNAPSHOT_POLICIES,
  MOCK_SSH_KEYS,
  MOCK_TEMPLATES,
  MOCK_TRAFFIC_RULES,
} from './fixtures'

function makeRouter(initialPath: string) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  void router.push(initialPath)
  return router
}

const adminUser: UserProfile = { ...MOCK_COMPUTE_USERS[0]! }
const memberUser: UserProfile = { ...MOCK_COMPUTE_USERS[1]! }
const readonlyUser: UserProfile = { ...MOCK_COMPUTE_USERS[2]! }

function mockBaseComputeGets(extra?: (path: string, args?: unknown) => unknown) {
  return vi.spyOn(apiClient, 'get').mockImplementation(async (path, args) => {
    const p = String(path)
    if (extra) {
      const custom = extra(p, args)
      if (custom !== undefined) return custom as never
    }
    if (p === '/api/v1/instances') {
      return {
        items: MOCK_INSTANCES,
        pagination: { limit: 50, has_more: false, total_count: 2, sort_by: 'created_at', sort_dir: 'desc' },
      } as never
    }
    if (p === '/api/v1/accounts') {
      return {
        items: MOCK_ACCOUNTS,
        pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
      } as never
    }
    if (p === '/api/v1/accounts/{id}/regions') return MOCK_REGIONS as never
    if (p === '/api/v1/me/quotas') return MOCK_QUOTA as never
    if (p === '/api/v1/users') {
      return {
        items: MOCK_COMPUTE_USERS,
        pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
      } as never
    }
    if (p === '/api/v1/traffic/breaker-locks') {
      return { items: MOCK_BREAKER_LOCKS, pagination: { limit: 100, has_more: false, sort_by: 'locked_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/destruction-countdowns') {
      return { items: MOCK_COUNTDOWNS, pagination: { limit: 100, has_more: false, sort_by: 'execute_after', sort_dir: 'asc' } } as never
    }
    if (p === '/api/v1/traffic/rules') {
      return { items: MOCK_TRAFFIC_RULES, pagination: { limit: 100, has_more: false, sort_by: 'id', sort_dir: 'asc' } } as never
    }
    if (p === '/api/v1/schedules') {
      return { items: [], pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/snapshot-policies') {
      return { items: MOCK_SNAPSHOT_POLICIES, pagination: { limit: 100, has_more: false, sort_by: 'id', sort_dir: 'asc' } } as never
    }
    if (p === '/api/v1/ip-rotation-policies') {
      return { items: [], pagination: { limit: 100, has_more: false, sort_by: 'id', sort_dir: 'asc' } } as never
    }
    if (p === '/api/v1/maintenance-locks') {
      return { items: [], pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/jobs') {
      return { items: [], pagination: { limit: 20, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/logs/audit') {
      return { items: [], pagination: { limit: 20, has_more: false, sort_by: 'occurred_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/traffic/instances/{id}/buckets') {
      return { items: [], pagination: { limit: 120, has_more: false, sort_by: 'bucket_start', sort_dir: 'asc' } } as never
    }
    if (p === '/api/v1/catalog/bundles') return MOCK_BUNDLES as never
    if (p === '/api/v1/catalog/blueprints') return MOCK_BLUEPRINTS as never
    if (p === '/api/v1/ssh-keys') {
      return { items: MOCK_SSH_KEYS, pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/templates') {
      return { items: MOCK_TEMPLATES, pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/firewall-templates') {
      return { items: MOCK_FIREWALL_TEMPLATES, pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/snapshots') {
      return { items: MOCK_SNAPSHOTS, pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/disks') {
      return { items: MOCK_DISKS, pagination: { limit: 100, has_more: false, sort_by: 'id', sort_dir: 'asc' } } as never
    }
    if (p === '/api/v1/dns/bindings') {
      return { items: [], pagination: { limit: 100, has_more: false, sort_by: 'fqdn', sort_dir: 'asc' } } as never
    }
    throw new Error(`Unexpected GET ${p}`)
  })
}

describe('Compute Instances, Create & Detail Views', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
    if (typeof window !== 'undefined' && typeof window.sessionStorage !== 'undefined') {
      window.sessionStorage.removeItem('cp_instances_view_mode')
    }
  })

  afterEach(() => {
    resetAuthStoreForTest()
    if (typeof window !== 'undefined' && typeof window.sessionStorage !== 'undefined') {
      window.sessionStorage.removeItem('cp_instances_view_mode')
    }
    vi.restoreAllMocks()
  })

  it('InstanceCard renders specs from bundle catalog without per-card fetches and emits semantic events', async () => {
    const router = makeRouter('/instances')
    await router.isReady()
    const wrapper = mount(InstanceCard, {
      props: {
        instance: MOCK_INSTANCES[0]!,
        bundle: MOCK_BUNDLES[0]!,
        selected: false,
        canManage: true,
      },
      global: { plugins: [router] },
    })

    expect(wrapper.text()).toContain('edge-sg-01')
    expect(wrapper.text()).toContain('2 vCPU')
    expect(wrapper.text()).toContain('0.5 GB')
    expect(wrapper.text()).toContain('20 GB')
    expect(wrapper.text()).toContain('203.0.113.10')

    await wrapper.find('[data-testid="instance-select-checkbox"]').trigger('change')
    expect(wrapper.emitted('toggle-select')?.[0]).toEqual(['inst_unlocked_1'])

    await wrapper.find('[data-testid="instance-manage-btn"]').trigger('click')
    expect(wrapper.emitted('open-menu')?.[0]?.[0]).toBe('inst_unlocked_1')
    expect(wrapper.emitted('action')?.[0]).toEqual([{ id: 'inst_unlocked_1', action: 'manage' }])
  })

  it('InstancesView defaults to card view, switches card<->table without extra fetch, applies query params, and separates unmonitor vs destroy', async () => {
    // 1. Readonly role: default card view, sees DisabledActionHint & disabled controls
    setAuthenticatedUser(readonlyUser)
    const router = makeRouter('/instances?state=running')
    await router.isReady()
    const roGetSpy = mockBaseComputeGets()
    const roWrapper = mount(InstancesView, { global: { plugins: [router] } })
    await flushPromises()

    // Initial ?state=running applied on first fetch
    expect(roGetSpy).toHaveBeenCalledWith(
      '/api/v1/instances',
      expect.objectContaining({
        params: expect.objectContaining({
          query: expect.objectContaining({ state: 'running' }),
        }),
      }),
    )
    // Never calls per-card getInstance
    expect(roGetSpy).not.toHaveBeenCalledWith('/api/v1/instances/{id}', expect.anything())
    expect(roWrapper.find('[data-testid="instances-cards-grid"]').exists()).toBe(true)
    expect(roWrapper.findAll('[data-testid="instance-card"]')).toHaveLength(2)
    expect(roWrapper.find('[data-testid="create-instance-disabled-btn"]').exists()).toBe(true)
    expect(roWrapper.find('[data-testid="filter-owner"]').exists()).toBe(false)
    expect((roWrapper.find('[data-testid="batch-destroy-btn"]').element as HTMLButtonElement).disabled).toBe(true)
    expect(roWrapper.find('[data-testid="disabled-action-reason"]').exists()).toBe(true)

    // 2. Member role: switch card <-> table preserves selection without re-fetching listInstances
    setAuthenticatedUser(memberUser)
    const memRouter = makeRouter('/instances')
    await memRouter.isReady()
    const memGetSpy = mockBaseComputeGets()
    const memWrapper = mount(InstancesView, { global: { plugins: [memRouter] } })
    await flushPromises()

    const initialListCalls = memGetSpy.mock.calls.filter(([p]) => String(p) === '/api/v1/instances').length
    expect(memWrapper.find('[data-testid="filter-owner"]').exists()).toBe(false)
    expect(memWrapper.find('[data-testid="create-instance-link"]').exists()).toBe(true)
    expect(memWrapper.find('[data-testid="instances-quota-banner"]').text()).toContain('剩余 7')

    // Select first card in card view
    const firstCardCheckbox = memWrapper.findAll('[data-testid="instance-select-checkbox"]')[0]!
    await firstCardCheckbox.trigger('change')
    expect(memWrapper.find('[data-testid="batch-menu-trigger"]').text()).toContain('1')

    // Switch to table view -> NO extra listInstances fetch, selection preserved!
    await memWrapper.find('[data-testid="view-mode-table"]').trigger('click')
    await flushPromises()
    expect(memWrapper.find('[data-testid="instances-table"]').exists()).toBe(true)
    expect(memWrapper.find('[data-testid="instances-mobile-cards"]').exists()).toBe(true)
    expect(
      memGetSpy.mock.calls.filter(([p]) => String(p) === '/api/v1/instances').length,
    ).toBe(initialListCalls)
    expect((memWrapper.find('[data-testid="select-instance-inst_unlocked_1"]').element as HTMLInputElement).checked).toBe(true)

    // Locked instance destroy button is disabled, unlocked is enabled in table view
    await memWrapper.find('[data-testid="table-manage-inst_locked_2"]').trigger('click')
    expect((memWrapper.find('[data-testid="action-destroy-inst_locked_2"]').element as HTMLButtonElement).disabled).toBe(true)
    await memWrapper.find('[data-testid="table-manage-inst_unlocked_1"]').trigger('click')
    expect((memWrapper.find('[data-testid="action-destroy-inst_unlocked_1"]').element as HTMLButtonElement).disabled).toBe(false)

    // Switch back to card view -> still no extra fetch
    await memWrapper.find('[data-testid="view-mode-cards"]').trigger('click')
    await flushPromises()
    expect(memWrapper.find('[data-testid="instances-cards-grid"]').exists()).toBe(true)
    expect(
      memGetSpy.mock.calls.filter(([p]) => String(p) === '/api/v1/instances').length,
    ).toBe(initialListCalls)

    // 3. Super admin: local filter + pagination reachability, unmonitor vs destroy separation & batch flow
    setAuthenticatedUser(adminUser)
    const adminRouter = makeRouter('/instances')
    await adminRouter.isReady()
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      const p = String(path)
      if (p === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ctok_destroy_1' } as never
      }
      if (p === '/api/v1/instances/{id}/actions') {
        return { job_id: 'job_act_1', status: 'queued', status_url: '/api/v1/jobs/job_act_1' } as never
      }
      if (p === '/api/v1/batches/preview') {
        return {
          action: 'reboot',
          total_count: 1,
          eligible_count: 1,
          targets: [{ instance_id: 'inst_unlocked_1', alias: 'edge-sg-01', eligible: true }],
        } as never
      }
      if (p === '/api/v1/batches') {
        return { batch_id: 'batch_1', status: 'queued', status_url: '/api/v1/batches/batch_1' } as never
      }
      throw new Error(`Unexpected POST ${p}`)
    })
    mockBaseComputeGets((p) => {
      if (p === '/api/v1/instances') {
        return {
          items: MOCK_INSTANCES,
          pagination: {
            limit: 50,
            has_more: true,
            next_cursor: 'cursor_2',
            total_count: null,
            sort_by: 'created_at',
            sort_dir: 'desc',
          },
        }
      }
      if (p === '/api/v1/batches/{id}') {
        return {
          id: 'batch_1',
          action: 'reboot',
          total_count: 1,
          succeeded_count: 1,
          failed_count: 0,
          pending_count: 0,
          cancelled_count: 0,
          created_at: '2026-12-31T12:00:00Z',
          items: [{ instance_id: 'inst_unlocked_1', job_id: 'job_b_1', status: 'succeeded' }],
        }
      }
      return undefined
    })

    const adminWrapper = mount(InstancesView, { global: { plugins: [adminRouter] } })
    await flushPromises()
    expect(adminWrapper.find('[data-testid="filter-owner"]').exists()).toBe(true)
    // Null total_count falls back to 本页 N 台
    expect(adminWrapper.find('[data-testid="instances-pagination"]').text()).toContain('本页 2 台')

    // Local tag filter with 0 matches still keeps next-page reachable when has_more is true
    await adminWrapper.find('[data-testid="filter-tag"]').setValue('nonexistent=tag')
    await flushPromises()
    expect(adminWrapper.find('[data-testid="instances-empty"]').exists()).toBe(true)
    expect((adminWrapper.find('[data-testid="next-page-btn"]').element as HTMLButtonElement).disabled).toBe(false)
    await adminWrapper.find('[data-testid="filter-tag"]').setValue('')
    await flushPromises()

    // Card menu -> Unmonitor flow (amber warning modal, no confirmation token needed)
    await adminWrapper.findAll('[data-testid="instance-manage-btn"]')[0]!.trigger('click')
    await flushPromises()
    await adminWrapper.find('[data-testid="action-unmonitor-inst_unlocked_1"]').trigger('click')
    await flushPromises()
    expect(adminWrapper.find('[data-testid="remove-monitoring-notice"]').text()).toContain('AWS 实例仍将继续运行并产生云端费用')
    await adminWrapper.find('[data-testid="confirm-remove-monitoring-btn"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/instances/{id}/actions',
      expect.objectContaining({
        body: expect.objectContaining({ action: 'remove_monitoring' }),
      }),
    )

    // Card menu -> Destroy flow (red danger modal, typed phrase + X-Confirmation-Token)
    await adminWrapper.findAll('[data-testid="instance-manage-btn"]')[0]!.trigger('click')
    await flushPromises()
    await adminWrapper.find('[data-testid="action-destroy-inst_unlocked_1"]').trigger('click')
    await flushPromises()
    expect(adminWrapper.find('[data-testid="danger-destroy-notice"]').exists()).toBe(true)
    await adminWrapper.find('[data-testid="confirm-phrase-input"]').setValue('edge-sg-01')
    await adminWrapper.find('[data-testid="confirm-danger-btn"]').trigger('click')
    await vi.waitFor(() => expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/instances/{id}/actions',
      expect.objectContaining({ confirmationToken: 'ctok_destroy_1' }),
    ))
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/auth/confirmations',
      expect.objectContaining({
        body: expect.objectContaining({ action: 'destroy' }),
      }),
    )

    // Batch preview -> stale invalidation check -> re-preview -> execute -> progress
    await adminWrapper.findAll('[data-testid="instance-select-checkbox"]')[0]!.trigger('change')
    await adminWrapper.find('[data-testid="batch-action-select"]').setValue('reboot')
    await adminWrapper.find('[data-testid="batch-preview-btn"]').trigger('click')
    await flushPromises()
    expect(adminWrapper.find('[data-testid="batch-preview-modal"]').exists()).toBe(true)

    // Changing batch action invalidates preview
    await adminWrapper.find('[data-testid="batch-action-select"]').setValue('refresh')
    await flushPromises()
    expect(adminWrapper.find('[data-testid="batch-preview-modal"]').exists()).toBe(false)

    // Re-preview reboot and execute
    await adminWrapper.find('[data-testid="batch-action-select"]').setValue('reboot')
    await adminWrapper.find('[data-testid="batch-preview-btn"]').trigger('click')
    await flushPromises()
    await adminWrapper.find('[data-testid="confirm-batch-preview-btn"]').trigger('click')
    await flushPromises()
    expect(adminWrapper.find('[data-testid="active-batch-panel"]').text()).toContain('batch_1')
  })

  it('InstanceCreateView enforces SSH key rule, template loading, pre-flight preview, and idempotent submit', async () => {
    // Readonly blocked
    setAuthenticatedUser(readonlyUser)
    const router = makeRouter('/instances/create')
    await router.isReady()
    mockBaseComputeGets()
    const roCreate = mount(InstanceCreateView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roCreate.find('[data-testid="readonly-create-banner"]').exists()).toBe(true)
    expect((roCreate.find('[data-testid="submit-create-btn"]').element as HTMLButtonElement).disabled).toBe(true)

    // Member flow
    setAuthenticatedUser(memberUser)
    mockBaseComputeGets()
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      const p = String(path)
      if (p === '/api/v1/instances/preview') {
        return {
          eligible: true,
          blockers: [],
          count: 1,
          price_available: true,
          estimated_monthly_cost: { amount_minor: 5000000, scale: 6, currency: 'USD' },
          quota_after: MOCK_QUOTA,
          aws_service_quota_ok: true,
        } as never
      }
      if (p === '/api/v1/instances') {
        return {
          job_id: 'job_create_1',
          status: 'queued',
          status_url: '/api/v1/jobs/job_create_1',
        } as never
      }
      throw new Error(`Unexpected POST ${p}`)
    })

    const w = mount(InstanceCreateView, { global: { plugins: [router] } })
    await flushPromises()

    // Linux requires explicit key or generate_new_key
    expect(w.find('[data-testid="linux-key-required-error"]').exists()).toBe(true)
    expect((w.find('[data-testid="submit-create-btn"]').element as HTMLButtonElement).disabled).toBe(true)

    // Select template and SSH key
    await w.find('[data-testid="load-template-select"]').setValue('tpl_sg_1')
    await flushPromises()
    await w.find('[data-testid="create-ssh-key-select"]').setValue('ssh_1')
    await flushPromises()

    expect(w.find('[data-testid="bundle-pricing-meta"]').text()).toContain('aws_lightsail_catalog')
    await w.find('[data-testid="preflight-preview-btn"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="preflight-result-box"]').text()).toContain('通过（可创建）')

    // Submit creation
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (String(path) === '/api/v1/jobs/{id}') {
        return {
          id: 'job_create_1',
          job_type: 'instance.create',
          status: 'running',
          attempt_count: 1,
          max_attempts: 3,
          created_at: '2026-12-31T12:00:00Z',
          updated_at: '2026-12-31T12:00:02Z',
        } as never
      }
      return [] as never
    })
    await w.find('[data-testid="submit-create-btn"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/instances',
      expect.objectContaining({
        idempotencyKey: expect.any(String),
      }),
    )
    expect(w.find('[data-testid="create-progress-panel"]').exists()).toBe(true)
  })

  it('InstanceDetailView renders 6 tabs, InstanceConnectDrawer with plaintext clearing, reveal-rdp, firewall save & countdown actions', async () => {
    setAuthenticatedUser(readonlyUser)
    const router = makeRouter('/instances/inst_unlocked_1')
    await router.isReady()

    function mockDetailGets(platform: 'linux' | 'windows' = 'linux') {
      return mockBaseComputeGets((p) => {
        if (p === '/api/v1/instances/{id}') {
          return {
            ...MOCK_INSTANCE_DETAIL,
            platform,
            protection_locked: true,
          }
        }
        if (p === '/api/v1/instances/{id}/ip-history') {
          return { items: [], pagination: { limit: 50, has_more: false, sort_by: 'started_at', sort_dir: 'desc' } }
        }
        if (p === '/api/v1/instances/{id}/firewall') {
          return {
            instance_id: 'inst_unlocked_1',
            rules: [{ protocol: 'tcp', from_port: 22, to_port: 22, cidrs: ['0.0.0.0/0'] }],
            verified_at: '2026-12-31T12:00:00Z',
            version: 1,
          }
        }
        if (p === '/api/v1/traffic/instances/{id}') {
          return {
            instance_id: 'inst_unlocked_1',
            period_start: '2026-12-01T00:00:00Z',
            period_end: '2027-01-01T00:00:00Z',
            network_in_bytes: 1000,
            network_out_bytes: 2000,
            total_bytes: 3000,
            quota_bytes: 1099511627776,
            quota_source: 'aws_bundle_verified',
            completeness: 'complete',
            stale: false,
            last_collected_at: '2026-12-31T12:00:00Z',
            next_collection_at: '2026-12-31T12:05:00Z',
          }
        }
        if (p === '/api/v1/traffic/instances/{id}/buckets') {
          return {
            items: [
              {
                instance_id: 'inst_unlocked_1',
                granularity_seconds: 86400,
                bucket_start: '2026-12-30T00:00:00Z',
                bucket_end: '2026-12-31T00:00:00Z',
                network_in_bytes: 1024 * 1024 * 1024,
                network_out_bytes: 512 * 1024 * 1024,
                total_bytes: 1536 * 1024 * 1024,
                status: 'valid',
              },
            ],
            pagination: { limit: 120, has_more: false, sort_by: 'bucket_start', sort_dir: 'asc' },
          }
        }
        if (p === '/api/v1/instances/{id}/access') {
          return platform === 'windows'
            ? {
                instance_id: 'inst_unlocked_1',
                platform: 'windows',
                username: 'Administrator',
                rdp_host: '203.0.113.10',
                rdp_port: 3389,
                password_status: 'ready',
                encrypted_password_data: 'BASE64_CIPHER_TEXT',
                decrypt_instructions: '请使用控制端受控解密接口或本地私钥解密',
              }
            : {
                instance_id: 'inst_unlocked_1',
                platform: 'linux',
                username: 'ubuntu',
                ssh_command: 'ssh -i ~/.ssh/alice.pem ubuntu@203.0.113.10',
              }
        }
        return undefined
      })
    }

    // Readonly: never calls /access, blocked in connect drawer, destroy/unmonitor disabled
    setAuthenticatedUser(readonlyUser)
    const roSpy = mockDetailGets('linux')
    const roDetail = mount(InstanceDetailView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roSpy).not.toHaveBeenCalledWith('/api/v1/instances/{id}/access', expect.anything())
    expect((roDetail.find('[data-testid="detail-unmonitor-btn"]').element as HTMLButtonElement).disabled).toBe(true)
    expect((roDetail.find('[data-testid="detail-destroy-btn"]').element as HTMLButtonElement).disabled).toBe(true)

    await roDetail.find('[data-testid="detail-connect-btn"]').trigger('click')
    await flushPromises()
    expect(roDetail.find('[data-testid="console-readonly-blocked"]').exists()).toBe(true)
    expect(roSpy).not.toHaveBeenCalledWith('/api/v1/instances/{id}/access', expect.anything())

    // Member Windows detail: 6 tabs + connect drawer reveal-rdp & plaintext clearing
    setAuthenticatedUser(memberUser)
    const memSpy = mockDetailGets('windows')
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      const p = String(path)
      if (p === '/api/v1/auth/confirmations') return { confirmation_token: 'ctok_detail_1' } as never
      if (p === '/api/v1/instances/{id}/access/reveal-rdp') {
        return {
          instance_id: 'inst_unlocked_1',
          instance_generation: 3,
          username: 'Administrator',
          plaintext_password: 'EphemeralRdp#Password1',
          retrieved_at: '2026-12-31T12:45:00Z',
        } as never
      }
      if (p === '/api/v1/destruction-countdowns/{id}/cancel') {
        return { ...MOCK_COUNTDOWNS[0]!, status: 'cancelled' } as never
      }
      return { job_id: 'job_d_1', status: 'queued', status_url: '/api/v1/jobs/job_d_1' } as never
    })
    const patchSpy = vi.spyOn(apiClient, 'patch').mockResolvedValue({
      ...MOCK_INSTANCE_DETAIL,
      protection_locked: false,
    } as never)
    const putSpy = vi.spyOn(apiClient, 'put').mockResolvedValue({
      job_id: 'job_fw_1',
      status: 'queued',
      status_url: '/api/v1/jobs/job_fw_1',
    } as never)

    const w = mount(InstanceDetailView, { global: { plugins: [router] } })
    await flushPromises()

    // Access endpoint is NOT eagerly requested on initial mount
    expect(memSpy).not.toHaveBeenCalledWith('/api/v1/instances/{id}/access', expect.anything())

    // Visible distinction between unmonitor & destroy zones
    expect(w.find('[data-testid="unmonitor-zone"]').text()).toContain('AWS 云端实例仍将继续运行')
    expect(w.find('[data-testid="destroy-zone"]').text()).toContain('永久销毁 AWS 云端实例')
    expect((w.find('[data-testid="detail-destroy-btn"]').element as HTMLButtonElement).disabled).toBe(true)

    // Unlock protection flow with ConfirmDangerModal + X-Confirmation-Token
    await w.find('[data-testid="unlock-protection-btn"]').trigger('click')
    await flushPromises()
    await w.find('[data-testid="confirm-danger-btn"]').trigger('click')
    await vi.waitFor(() => expect(patchSpy).toHaveBeenCalledWith(
      '/api/v1/instances/{id}',
      expect.objectContaining({
        confirmationToken: 'ctok_detail_1',
        body: { protection_locked: false },
      }),
    ))

    // Open Connect Drawer -> lazily fetches access & reveals RDP password
    await w.find('[data-testid="detail-connect-btn"]').trigger('click')
    await flushPromises()
    expect(memSpy).toHaveBeenCalledWith('/api/v1/instances/{id}/access', expect.anything())
    await w.find('[data-testid="reveal-rdp-btn"]').trigger('click')
    await vi.waitFor(() => expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/instances/{id}/access/reveal-rdp',
      expect.objectContaining({ confirmationToken: 'ctok_detail_1' }),
    ))
    await flushPromises()
    expect(w.find('[data-testid="revealed-rdp-box"]').text()).toContain('EphemeralRdp#Password1')

    // Closing drawer immediately clears plaintext RDP password from DOM
    await w.find('[data-testid="close-connect-drawer-btn"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="revealed-rdp-box"]').exists()).toBe(false)
    await w.find('[data-testid="detail-connect-btn"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="revealed-rdp-box"]').exists()).toBe(false)
    await w.find('[data-testid="close-connect-drawer-btn"]').trigger('click')

    // Navigate across all 6 underline tabs (Monitor, Firewall, Storage, Automation, Logs, Overview)
    await w.find('[data-testid="tab-monitor"]').trigger('click')
    expect(w.find('[data-testid="panel-monitor"]').exists()).toBe(true)

    await w.find('[data-testid="tab-firewall"]').trigger('click')
    await w.find('[data-testid="save-firewall-btn"]').trigger('click')
    await flushPromises()
    expect(putSpy).toHaveBeenCalledWith('/api/v1/instances/{id}/firewall', expect.any(Object))

    await w.find('[data-testid="tab-storage"]').trigger('click')
    expect(w.find('[data-testid="panel-storage"]').exists()).toBe(true)

    await w.find('[data-testid="tab-automation"]').trigger('click')
    expect(w.find('[data-testid="panel-automation"]').exists()).toBe(true)

    await w.find('[data-testid="tab-logs"]').trigger('click')
    expect(w.find('[data-testid="panel-logs"]').exists()).toBe(true)

    await w.find('[data-testid="tab-overview"]').trigger('click')
    expect(w.find('[data-testid="panel-overview"]').exists()).toBe(true)

    // Cancel active countdown banner
    await w.find('[data-testid="cancel-countdown-btn"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/destruction-countdowns/{id}/cancel',
      expect.any(Object),
    )
  })

  it('InstanceDetailView discards stale out-of-order responses on rapid :id route switching', async () => {
    setAuthenticatedUser(memberUser)
    const router = makeRouter('/instances/inst_unlocked_1')
    await router.isReady()

    let resolveFirstInst!: (val: unknown) => void
    let resolveSecondInst!: (val: unknown) => void
    let instCall = 0

    mockBaseComputeGets((p) => {
      if (p === '/api/v1/instances/{id}') {
        instCall++
        if (instCall === 1) {
          return new Promise((resolve) => {
            resolveFirstInst = resolve
          })
        }
        return new Promise((resolve) => {
          resolveSecondInst = resolve
        })
      }
      if (p === '/api/v1/instances/{id}/ip-history') {
        return { items: [], pagination: { limit: 50, has_more: false, sort_by: 'started_at', sort_dir: 'desc' } }
      }
      if (p === '/api/v1/instances/{id}/firewall') {
        return { instance_id: 'inst_locked_2', rules: [], verified_at: '2026-12-31T12:00:00Z', version: 1 }
      }
      if (p === '/api/v1/traffic/instances/{id}') {
        return null
      }
      return undefined
    })

    const w = mount(InstanceDetailView, { global: { plugins: [router] } })
    await flushPromises()

    // Navigate rapidly to second instance before first instance resolves
    await router.push('/instances/inst_locked_2')
    await flushPromises()

    // Resolve second instance first, then stale first instance later
    resolveSecondInst({
      ...MOCK_INSTANCE_DETAIL,
      id: 'inst_locked_2',
      alias: 'win-static-02',
      platform: 'windows',
    })
    await flushPromises()
    expect(w.text()).toContain('win-static-02')

    // Stale first response arrives out of order -> must NOT overwrite second instance
    resolveFirstInst({
      ...MOCK_INSTANCE_DETAIL,
      id: 'inst_unlocked_1',
      alias: 'edge-sg-01',
      platform: 'linux',
    })
    await flushPromises()
    expect(w.text()).toContain('win-static-02')
    expect(w.text()).not.toContain('edge-sg-01')
  })

  it('C-01/C-02/C-03: InstancesView prunes hidden selections on local filters, aligns batch targets, navigates countdown strip, and renders stale preview notice', async () => {
    setAuthenticatedUser(adminUser)
    const router = makeRouter('/instances')
    await router.isReady()

    mockBaseComputeGets((p) => {
      if (p === '/api/v1/batches/{id}') {
        return {
          id: 'batch_visible_only',
          action: 'reboot',
          total_count: 1,
          succeeded_count: 1,
          failed_count: 0,
          pending_count: 0,
          cancelled_count: 0,
          created_at: '2026-12-31T12:00:00Z',
          items: [{ instance_id: 'inst_unlocked_1', job_id: 'job_v_1', status: 'succeeded' }],
        }
      }
      return undefined
    })

    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      const p = String(path)
      if (p === '/api/v1/batches/preview') {
        return {
          action: 'reboot',
          total_count: 1,
          eligible_count: 1,
          targets: [{ instance_id: 'inst_unlocked_1', alias: 'edge-sg-01', eligible: true }],
        } as never
      }
      if (p === '/api/v1/batches') {
        return { batch_id: 'batch_visible_only', status: 'queued', status_url: '/api/v1/batches/batch_visible_only' } as never
      }
      throw new Error(`Unexpected POST ${p}`)
    })

    const w = mount(InstancesView, { global: { plugins: [router] } })
    await flushPromises()

    // Select both instances on current page
    const checkboxes = w.findAll('[data-testid="instance-select-checkbox"]')
    expect(checkboxes).toHaveLength(2)
    await checkboxes[0]!.trigger('change')
    await checkboxes[1]!.trigger('change')
    expect(w.find('[data-testid="batch-menu-trigger"]').text()).toContain('2')

    // Apply local tag filter hiding inst_locked_2 (env=staging) -> selection prunes to inst_unlocked_1 only
    await w.find('[data-testid="filter-tag"]').setValue('env=prod')
    await flushPromises()
    expect(w.findAll('[data-testid="instance-card"]')).toHaveLength(1)
    expect(w.find('[data-testid="batch-menu-trigger"]').text()).toContain('1')
    expect(w.find('[data-testid="selection-notice"]').text()).toContain('1')

    // Batch preview & execution send strictly visible selected IDs
    await w.find('[data-testid="batch-action-select"]').setValue('reboot')
    await w.find('[data-testid="batch-preview-btn"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/batches/preview',
      expect.objectContaining({
        body: expect.objectContaining({ instance_ids: ['inst_unlocked_1'] }),
      }),
    )

    // C-03: Changing batch action while preview modal is open renders stale notice with re-preview button
    await w.find('[data-testid="batch-action-select"]').setValue('refresh')
    await flushPromises()
    expect(w.find('[data-testid="batch-preview-modal"]').exists()).toBe(false)
    expect(w.find('[data-testid="batch-preview-stale-notice"]').exists()).toBe(true)
    expect(w.find('[data-testid="batch-repreview-btn"]').exists()).toBe(true)

    // Re-preview & execute batch strictly with visible target
    await w.find('[data-testid="batch-action-select"]').setValue('reboot')
    await w.find('[data-testid="batch-repreview-btn"]').trigger('click')
    await flushPromises()
    await w.find('[data-testid="confirm-batch-preview-btn"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/batches',
      expect.objectContaining({
        body: expect.objectContaining({ instance_ids: ['inst_unlocked_1'] }),
      }),
    )

    // C-02: Clear tag filter, click countdown strip "查看处理" on inst_locked_2 -> routes to /traffic/countdowns
    const pushSpy = vi.spyOn(router, 'push').mockResolvedValue(undefined as never)
    await w.find('[data-testid="filter-tag"]').setValue('')
    await flushPromises()
    const countdownLink = w.find('.cp-inst-countdown-link')
    expect(countdownLink.exists()).toBe(true)
    await countdownLink.trigger('click')
    await flushPromises()
    expect(pushSpy).toHaveBeenCalledWith({
      path: '/traffic/countdowns',
      query: { instance_id: 'inst_locked_2' },
    })
  })

  it('C-04: InstanceCreateView disables submit on ineligible preflight and invalidates preflight on extended field changes', async () => {
    setAuthenticatedUser(memberUser)
    const router = makeRouter('/instances/create')
    await router.isReady()
    mockBaseComputeGets()
    vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (String(path) === '/api/v1/instances/preview') {
        return {
          eligible: false,
          blockers: ['配额不足'],
          count: 1,
          price_available: true,
          estimated_monthly_cost: { amount_minor: 5000000, scale: 6, currency: 'USD' },
          quota_after: MOCK_QUOTA,
          aws_service_quota_ok: false,
        } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    const w = mount(InstanceCreateView, { global: { plugins: [router] } })
    await flushPromises()
    await w.find('[data-testid="create-ssh-key-select"]').setValue('ssh_1')
    await flushPromises()

    expect((w.find('[data-testid="submit-create-btn"]').element as HTMLButtonElement).disabled).toBe(false)
    await w.find('[data-testid="preflight-preview-btn"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="preflight-result-box"]').text()).toContain('被拦截')
    expect((w.find('[data-testid="submit-create-btn"]').element as HTMLButtonElement).disabled).toBe(true)

    // Changing availability_zone invalidates preflight result
    await w.find('[data-testid="create-az-select"]').setValue('ap-southeast-1a')
    await flushPromises()
    expect(w.find('[data-testid="preflight-result-box"]').exists()).toBe(false)
    expect((w.find('[data-testid="submit-create-btn"]').element as HTMLButtonElement).disabled).toBe(false)
  })

  it('InstanceCreateView localizes no_user_quota_configured blocker and polls getJob when status_url is a creation batch', async () => {
    setAuthenticatedUser(memberUser)
    const router = makeRouter('/instances/create')
    await router.isReady()
    const getSpy = mockBaseComputeGets((path) => {
      if (path === '/api/v1/jobs/{id}') {
        return {
          id: 'job_create_1',
          job_type: 'create_instance',
          status: 'running',
          attempt_count: 1,
          max_attempts: 3,
          created_at: '2026-12-31T12:00:00Z',
          updated_at: '2026-12-31T12:00:01Z',
        }
      }
      return undefined
    })
    let previewCall = 0
    vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (String(path) === '/api/v1/instances/preview') {
        previewCall += 1
        return {
          eligible: previewCall > 1,
          blockers: previewCall === 1 ? ['no_user_quota_configured'] : [],
          count: 1,
          price_available: true,
          estimated_monthly_cost: { amount_minor: 5000000, scale: 6, currency: 'USD' },
          quota_after: MOCK_QUOTA,
          aws_service_quota_ok: true,
        } as never
      }
      if (String(path) === '/api/v1/instances') {
        return {
          job_id: 'job_create_1',
          batch_id: 'batch_create_1',
          status: 'queued',
          status_url: '/api/v1/instances/batches/batch_create_1',
        } as never
      }
      throw new Error(`Unexpected POST ${String(path)}`)
    })

    const w = mount(InstanceCreateView, { global: { plugins: [router] } })
    await flushPromises()
    await w.find('[data-testid="create-ssh-key-select"]').setValue('ssh_1')
    await flushPromises()

    await w.find('[data-testid="preflight-preview-btn"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="preflight-result-box"]').text()).toContain('当前用户尚未配置可用配额策略')
    expect((w.find('[data-testid="submit-create-btn"]').element as HTMLButtonElement).disabled).toBe(true)

    await w.find('[data-testid="preflight-preview-btn"]').trigger('click')
    await flushPromises()
    await w.find('[data-testid="submit-create-btn"]').trigger('click')
    await flushPromises()

    expect(getSpy).toHaveBeenCalledWith('/api/v1/jobs/{id}', expect.objectContaining({ params: { path: { id: 'job_create_1' } } }))
    expect(getSpy).not.toHaveBeenCalledWith('/api/v1/batches/{id}', expect.anything())
  })

  it('C-05/C-06: InstanceDetailView & InstanceConnectDrawer handle clipboard failure fallback and display quota-forbids-destroy reason instead of PROTECTION_LOCKED', async () => {
    setAuthenticatedUser(memberUser)
    const router = makeRouter('/instances/inst_unlocked_1')
    await router.isReady()

    const originalClipboard = navigator.clipboard
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: vi.fn().mockRejectedValue(new Error('Clipboard denied')),
      },
    })

    try {
      mockBaseComputeGets((p) => {
        if (p === '/api/v1/instances/{id}') {
          return {
            ...MOCK_INSTANCE_DETAIL,
            platform: 'linux',
            protection_locked: false,
          }
        }
        if (p === '/api/v1/me/quotas') {
          return {
            ...MOCK_QUOTA,
            allow_destroy: false,
          }
        }
        if (p === '/api/v1/instances/{id}/ip-history') {
          return { items: [], pagination: { limit: 50, has_more: false, sort_by: 'started_at', sort_dir: 'desc' } }
        }
        if (p === '/api/v1/instances/{id}/firewall') {
          return { instance_id: 'inst_unlocked_1', rules: [], verified_at: '2026-12-31T12:00:00Z', version: 1 }
        }
        if (p === '/api/v1/traffic/instances/{id}') return null
        if (p === '/api/v1/instances/{id}/access') {
          return {
            instance_id: 'inst_unlocked_1',
            platform: 'linux',
            username: 'ubuntu',
            ssh_command: 'ssh -i ~/.ssh/alice.pem ubuntu@203.0.113.10',
          }
        }
        return undefined
      })

      const w = mount(InstanceDetailView, { global: { plugins: [router] } })
      await flushPromises()

      // C-06: unlocked instance + allow_destroy=false -> disabled with quota reason (NOT PROTECTION_LOCKED)
      expect((w.find('[data-testid="detail-destroy-btn"]').element as HTMLButtonElement).disabled).toBe(true)
      const destroyReason = w.find('#detail-destroy-hint-reason')
      expect(destroyReason.exists()).toBe(true)
      expect(destroyReason.text()).toContain('禁止销毁')
      expect(destroyReason.text()).not.toContain('销毁保护')

      // C-05 (InstanceDetailView): failed IPv4 copy shows manual fallback notice
      await w.find('button[aria-label*="复制公网 IPv4"]').trigger('click')
      await flushPromises()
      expect(w.find('[data-testid="detail-copy-fallback"]').exists()).toBe(true)
      expect(w.find('[data-testid="detail-copy-fallback"]').text()).toContain('手动选中')

      // C-05 (InstanceConnectDrawer): failed SSH copy does not flip button to 已复制命令 and shows fallback notice
      await w.find('[data-testid="detail-connect-btn"]').trigger('click')
      await flushPromises()
      await w.find('[data-testid="copy-ssh-cmd-btn"]').trigger('click')
      await flushPromises()
      expect(w.find('[data-testid="copy-ssh-cmd-btn"]').text()).not.toContain('已复制命令')
      expect(w.find('[data-testid="connect-copy-fallback"]').exists()).toBe(true)
      expect(w.find('[data-testid="connect-copy-fallback"]').text()).toContain('手动选中')
    } finally {
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: originalClipboard,
      })
    }
  })
})
