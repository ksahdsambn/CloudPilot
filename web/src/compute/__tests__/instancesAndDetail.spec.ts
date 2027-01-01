import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient, type UserProfile } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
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

function mockBaseComputeGets(extra?: (path: string) => unknown) {
  return vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
    const p = String(path)
    if (extra) {
      const custom = extra(p)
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
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
  })

  it('InstancesView enforces 3-role visibility, separates unmonitor vs destroy, and runs batch preview/execution', async () => {
    // 1. Readonly role: sees DisabledActionHint and disabled action controls
    setAuthenticatedUser(readonlyUser)
    const router = makeRouter('/instances')
    await router.isReady()
    mockBaseComputeGets()
    const roWrapper = mount(InstancesView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roWrapper.find('[data-testid="create-instance-disabled-btn"]').exists()).toBe(true)
    expect(roWrapper.find('[data-testid="filter-owner"]').exists()).toBe(false)
    expect(roWrapper.find('[data-testid="instances-mobile-cards"]').exists()).toBe(true)
    expect((roWrapper.find('[data-testid="batch-destroy-btn"]').element as HTMLButtonElement).disabled).toBe(true)
    expect(roWrapper.find('[data-testid="disabled-action-reason"]').exists()).toBe(true)

    // 2. Member role: cannot see owner filter, can operate own unlocked instance
    setAuthenticatedUser(memberUser)
    const memWrapper = mount(InstancesView, { global: { plugins: [router] } })
    await flushPromises()
    expect(memWrapper.find('[data-testid="filter-owner"]').exists()).toBe(false)
    expect(memWrapper.find('[data-testid="create-instance-link"]').exists()).toBe(true)
    expect(memWrapper.find('[data-testid="instances-quota-banner"]').text()).toContain('剩余 7')
    // Locked instance destroy button is disabled, unlocked is enabled
    expect((memWrapper.find('[data-testid="action-destroy-inst_locked_2"]').element as HTMLButtonElement).disabled).toBe(true)
    expect((memWrapper.find('[data-testid="action-destroy-inst_unlocked_1"]').element as HTMLButtonElement).disabled).toBe(false)

    // 3. Super admin: sees owner filter, tests unmonitor vs destroy separation & batch flow
    setAuthenticatedUser(adminUser)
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

    const adminWrapper = mount(InstancesView, { global: { plugins: [router] } })
    await flushPromises()
    expect(adminWrapper.find('[data-testid="filter-owner"]').exists()).toBe(true)

    // Unmonitor flow (neutral/warning modal, no confirmation token needed)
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

    // Destroy flow (red danger modal, typed phrase + X-Confirmation-Token)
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
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/instances/{id}/actions',
      expect.objectContaining({
        confirmationToken: 'ctok_destroy_1',
        body: expect.objectContaining({ action: 'destroy' }),
      }),
    )

    // Batch preview -> execute -> progress
    await adminWrapper.find('[data-testid="select-instance-inst_unlocked_1"]').setValue(true)
    await adminWrapper.find('[data-testid="batch-action-select"]').setValue('reboot')
    await adminWrapper.find('[data-testid="batch-preview-btn"]').trigger('click')
    await flushPromises()
    expect(adminWrapper.find('[data-testid="batch-preview-modal"]').exists()).toBe(true)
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

  it('InstanceDetailView separates unmonitor vs destroy, supports tabs, reveal-rdp, firewall save & countdown actions', async () => {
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

    // Readonly: blocked from console access & destroy/unmonitor
    setAuthenticatedUser(readonlyUser)
    mockDetailGets('linux')
    const roDetail = mount(InstanceDetailView, { global: { plugins: [router] } })
    await flushPromises()
    expect((roDetail.find('[data-testid="detail-unmonitor-btn"]').element as HTMLButtonElement).disabled).toBe(true)
    expect((roDetail.find('[data-testid="detail-destroy-btn"]').element as HTMLButtonElement).disabled).toBe(true)
    await roDetail.find('[data-testid="tab-console"]').trigger('click')
    expect(roDetail.find('[data-testid="console-readonly-blocked"]').exists()).toBe(true)

    // Member Windows detail: reveal-rdp with confirmation token, firewall update, countdown cancel, protection unlock
    setAuthenticatedUser(memberUser)
    mockDetailGets('windows')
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

    // Console tab -> reveal RDP password
    await w.find('[data-testid="tab-console"]').trigger('click')
    await w.find('[data-testid="reveal-rdp-btn"]').trigger('click')
    await vi.waitFor(() => expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/instances/{id}/access/reveal-rdp',
      expect.objectContaining({ confirmationToken: 'ctok_detail_1' }),
    ))
    await flushPromises()
    expect(w.find('[data-testid="revealed-rdp-box"]').text()).toContain('EphemeralRdp#Password1')

    // Firewall tab -> save
    await w.find('[data-testid="tab-firewall"]').trigger('click')
    await w.find('[data-testid="save-firewall-btn"]').trigger('click')
    await flushPromises()
    expect(putSpy).toHaveBeenCalledWith('/api/v1/instances/{id}/firewall', expect.any(Object))

    // Cancel active countdown banner
    await w.find('[data-testid="cancel-countdown-btn"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/destruction-countdowns/{id}/cancel',
      expect.any(Object),
    )
  })
})

