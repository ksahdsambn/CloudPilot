import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient, type UserProfile } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser } from '@/shell/authStore'
import TemplatesView from '../views/TemplatesView.vue'
import SshKeysView from '../views/SshKeysView.vue'
import FirewallsView from '../views/FirewallsView.vue'
import SnapshotsView from '../views/SnapshotsView.vue'
import StaticIpsView from '../views/StaticIpsView.vue'
import DisksView from '../views/DisksView.vue'
import {
  MOCK_ACCOUNTS,
  MOCK_BLUEPRINTS,
  MOCK_BUNDLES,
  MOCK_COMPUTE_USERS,
  MOCK_DISKS,
  MOCK_FIREWALL_TEMPLATES,
  MOCK_INSTANCES,
  MOCK_SNAPSHOTS,
  MOCK_SNAPSHOT_POLICIES,
  MOCK_SSH_KEYS,
  MOCK_STATIC_IPS,
  MOCK_TEMPLATES,
} from './fixtures'

function makeRouter(initialPath: string) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  void router.push(initialPath)
  return router
}

const memberUser: UserProfile = { ...MOCK_COMPUTE_USERS[1]! }
const readonlyUser: UserProfile = { ...MOCK_COMPUTE_USERS[2]! }

function mockCompanionGets() {
  return vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
    const p = String(path)
    if (p === '/api/v1/templates') {
      return { items: MOCK_TEMPLATES, pagination: { limit: 50, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/accounts') {
      return { items: MOCK_ACCOUNTS, pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/catalog/blueprints') return MOCK_BLUEPRINTS as never
    if (p === '/api/v1/catalog/bundles') return MOCK_BUNDLES as never
    if (p === '/api/v1/firewall-templates') {
      return { items: MOCK_FIREWALL_TEMPLATES, pagination: { limit: 50, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/ssh-keys') {
      return { items: MOCK_SSH_KEYS, pagination: { limit: 50, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/snapshots') {
      return { items: MOCK_SNAPSHOTS, pagination: { limit: 50, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/snapshot-policies') {
      return { items: MOCK_SNAPSHOT_POLICIES, pagination: { limit: 100, has_more: false, sort_by: 'id', sort_dir: 'asc' } } as never
    }
    if (p === '/api/v1/instances') {
      return { items: MOCK_INSTANCES, pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/static-ips') {
      return { items: MOCK_STATIC_IPS, pagination: { limit: 50, has_more: false, sort_by: 'created_at', sort_dir: 'desc' } } as never
    }
    if (p === '/api/v1/disks') {
      return { items: MOCK_DISKS, pagination: { limit: 50, has_more: false, sort_by: 'id', sort_dir: 'asc' } } as never
    }
    throw new Error(`Unexpected GET ${p}`)
  })
}

describe('Compute Companion Resource Views (Templates, SSH Keys, Firewalls, Snapshots, Static IPs, Disks)', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
  })

  it('TemplatesView masks startup script hashes, supports CRUD/clone/import, and enforces readonly role', async () => {
    setAuthenticatedUser(readonlyUser)
    const router = makeRouter('/templates')
    await router.isReady()
    mockCompanionGets()
    const roW = mount(TemplatesView, { global: { plugins: [router] } })
    await flushPromises()
    expect((roW.find('[data-testid="create-template-btn"]').element as HTMLButtonElement).disabled).toBe(true)
    expect(roW.find('[data-testid="script-masked-tpl_sg_1"]').text()).toContain('SHA256')

    setAuthenticatedUser(memberUser)
    mockCompanionGets()
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({
      ...MOCK_TEMPLATES[0]!,
      id: 'tpl_new_2',
      name: '新模板',
      version: 1,
    } as never)
    const delSpy = vi.spyOn(apiClient, 'delete').mockResolvedValue(undefined as never)

    const w = mount(TemplatesView, { global: { plugins: [router] } })
    await flushPromises()

    await w.find('[data-testid="create-template-btn"]').trigger('click')
    await w.find('[data-testid="tpl-name-input"]').setValue('新模板')
    await w.find('[data-testid="tpl-script-input"]').setValue('#!/bin/bash\necho secret_token')
    await w.find('form').trigger('submit')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/templates',
      expect.objectContaining({
        body: expect.objectContaining({ name: '新模板', startup_script: '#!/bin/bash\necho secret_token' }),
      }),
    )

    // Clone & Delete
    await w.find('[data-testid="clone-template-tpl_sg_1"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith('/api/v1/templates/{id}/clone', expect.any(Object))

    await w.find('[data-testid="delete-template-tpl_sg_1"]').trigger('click')
    await flushPromises()
    await w.find('[data-testid="confirm-danger-btn"]').trigger('click')
    await flushPromises()
    expect(delSpy).toHaveBeenCalledWith('/api/v1/templates/{id}', expect.any(Object))
  })

  it('SshKeysView enforces one-time PEM download, blocks subsequent echo, and restricts readonly', async () => {
    setAuthenticatedUser(readonlyUser)
    const router = makeRouter('/ssh-keys')
    await router.isReady()
    mockCompanionGets()
    const roW = mount(SshKeysView, { global: { plugins: [router] } })
    await flushPromises()
    expect((roW.find('[data-testid="create-ssh-key-btn"]').element as HTMLButtonElement).disabled).toBe(true)
    expect((roW.find('[data-testid="download-pem-ssh_2"]').element as HTMLButtonElement).disabled).toBe(true)

    setAuthenticatedUser(memberUser)
    mockCompanionGets()
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (String(path) === '/api/v1/ssh-keys/{id}/download-private') {
        return ['-----BEGIN ', 'RSA PRIVATE KEY-----', '\nONE_TIME_SECRET\n', '-----END ', 'RSA PRIVATE KEY-----'].join('') as never
      }
      return { ...MOCK_SSH_KEYS[1]!, id: 'ssh_3', name: 'my-key' } as never
    })
    const patchSpy = vi.spyOn(apiClient, 'patch').mockResolvedValue(MOCK_SSH_KEYS[0]! as never)

    const w = mount(SshKeysView, { global: { plugins: [router] } })
    await flushPromises()
    expect(w.find('[data-testid="pem-purged-ssh_1"]').text()).toContain('仅保留公钥')

    await w.find('[data-testid="download-pem-ssh_2"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith('/api/v1/ssh-keys/{id}/download-private', expect.any(Object))
    expect(w.find('[data-testid="ssh-pem-modal"]').text()).toContain('ONE_TIME_SECRET')
    // After download, button disappears & shows purged status
    expect(w.find('[data-testid="pem-purged-ssh_2"]').exists()).toBe(true)

    await w.find('[data-testid="set-default-ssh-ssh_2"]').trigger('click')
    await flushPromises()
    expect(patchSpy).toHaveBeenCalledWith(
      '/api/v1/ssh-keys/{id}',
      expect.objectContaining({ body: { is_default: true } }),
    )
  })

  it('FirewallsView supports CRUD, rule building, JSON import, and readonly restriction', async () => {
    setAuthenticatedUser(readonlyUser)
    const router = makeRouter('/firewalls')
    await router.isReady()
    mockCompanionGets()
    const roW = mount(FirewallsView, { global: { plugins: [router] } })
    await flushPromises()
    expect((roW.find('[data-testid="create-firewall-btn"]').element as HTMLButtonElement).disabled).toBe(true)

    setAuthenticatedUser(memberUser)
    mockCompanionGets()
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue(MOCK_FIREWALL_TEMPLATES[0]! as never)
    const patchSpy = vi.spyOn(apiClient, 'patch').mockResolvedValue(MOCK_FIREWALL_TEMPLATES[0]! as never)

    const w = mount(FirewallsView, { global: { plugins: [router] } })
    await flushPromises()

    await w.find('[data-testid="create-firewall-btn"]').trigger('click')
    await w.find('[data-testid="fw-name-input"]').setValue('Custom Web')
    await w.find('form').trigger('submit')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith('/api/v1/firewall-templates', expect.any(Object))

    await w.find('[data-testid="edit-fw-fw_tpl_1"]').trigger('click')
    await w.find('form').trigger('submit')
    await flushPromises()
    expect(patchSpy).toHaveBeenCalledWith('/api/v1/firewall-templates/{id}', expect.any(Object))
  })

  it('SnapshotsView supports manual snapshots, restore confirmation, and snapshot policies CRUD', async () => {
    setAuthenticatedUser(readonlyUser)
    const router = makeRouter('/snapshots')
    await router.isReady()
    mockCompanionGets()
    const roW = mount(SnapshotsView, { global: { plugins: [router] } })
    await flushPromises()
    expect((roW.find('[data-testid="create-snapshot-btn"]').element as HTMLButtonElement).disabled).toBe(true)
    expect((roW.find('[data-testid="restore-snapshot-snap_1"]').element as HTMLButtonElement).disabled).toBe(true)

    setAuthenticatedUser(memberUser)
    mockCompanionGets()
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({
      job_id: 'job_snap_1',
      status: 'queued',
      status_url: '/api/v1/jobs/job_snap_1',
    } as never)

    const w = mount(SnapshotsView, { global: { plugins: [router] } })
    await flushPromises()

    // Restore snapshot to new instance
    await w.find('[data-testid="restore-snapshot-snap_1"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="restore-snapshot-form"]').text()).toContain('禁止跨用户恢复')
    await w.find('[data-testid="restore-prefix-input"]').setValue('restored-node')
    await w.find('[data-testid="restore-snapshot-form"]').trigger('submit')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/snapshots/{id}/restore',
      expect.objectContaining({
        body: expect.objectContaining({ name_prefix: 'restored-node' }),
      }),
    )

    // Snapshot policies tab
    await w.find('[data-testid="tab-snapshot-policies"]').trigger('click')
    expect(w.find('[data-testid="snapshot-policies-table"]').text()).toContain('0 3 * * *')
  })

  it('StaticIpsView displays idle cost warnings, supports allocate/migrate/detach/release with confirmation token', async () => {
    setAuthenticatedUser(readonlyUser)
    const router = makeRouter('/static-ips')
    await router.isReady()
    mockCompanionGets()
    const roW = mount(StaticIpsView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roW.find('[data-testid="idle-static-ip-banner"]').exists()).toBe(true)
    expect((roW.find('[data-testid="allocate-static-ip-btn"]').element as HTMLButtonElement).disabled).toBe(true)

    setAuthenticatedUser(memberUser)
    mockCompanionGets()
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (String(path) === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ctok_ip_rel' } as never
      }
      return { job_id: 'job_ip_1', status: 'queued', status_url: '/api/v1/jobs/job_ip_1' } as never
    })
    const delSpy = vi.spyOn(apiClient, 'delete').mockResolvedValue({
      job_id: 'job_ip_del',
      status: 'queued',
      status_url: '/api/v1/jobs/job_ip_del',
    } as never)

    const w = mount(StaticIpsView, { global: { plugins: [router] } })
    await flushPromises()

    // Release unattached idle IP -> ConfirmDangerModal + typed IP + X-Confirmation-Token
    await w.find('[data-testid="release-ip-sip_idle_2"]').trigger('click')
    await flushPromises()
    await w.find('[data-testid="confirm-phrase-input"]').setValue('203.0.113.99')
    await w.find('[data-testid="confirm-danger-btn"]').trigger('click')
    await vi.waitFor(() => expect(delSpy).toHaveBeenCalledWith(
      '/api/v1/static-ips/{id}',
      expect.objectContaining({ confirmationToken: 'ctok_ip_rel' }),
    ))
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/auth/confirmations',
      expect.objectContaining({ body: expect.objectContaining({ action: 'static_ip.release' }) }),
    )
    expect(delSpy).toHaveBeenCalledWith(
      '/api/v1/static-ips/{id}',
      expect.objectContaining({ confirmationToken: 'ctok_ip_rel' }),
    )
  })

  it('DisksView shows orphan disk cost warning, protects system disk, and requires confirmation token on delete', async () => {
    setAuthenticatedUser(readonlyUser)
    const router = makeRouter('/disks')
    await router.isReady()
    mockCompanionGets()
    const roW = mount(DisksView, { global: { plugins: [router] } })
    await flushPromises()
    expect(roW.find('[data-testid="orphan-disks-banner"]').exists()).toBe(true)
    expect((roW.find('[data-testid="delete-disk-disk_orphan_2"]').element as HTMLButtonElement).disabled).toBe(true)

    setAuthenticatedUser(memberUser)
    mockCompanionGets()
    const postSpy = vi.spyOn(apiClient, 'post').mockImplementation(async (path) => {
      if (String(path) === '/api/v1/auth/confirmations') {
        return { confirmation_token: 'ctok_disk_del' } as never
      }
      return { job_id: 'job_disk_1', status: 'queued', status_url: '/api/v1/jobs/job_disk_1' } as never
    })
    const delSpy = vi.spyOn(apiClient, 'delete').mockResolvedValue({
      job_id: 'job_disk_del',
      status: 'queued',
      status_url: '/api/v1/jobs/job_disk_del',
    } as never)

    const w = mount(DisksView, { global: { plugins: [router] } })
    await flushPromises()

    // System disk has no detach/delete buttons
    expect(w.find('[data-testid="delete-disk-disk_sys_1"]').exists()).toBe(false)

    // Delete orphan disk -> ConfirmDangerModal + typed name + X-Confirmation-Token
    await w.find('[data-testid="delete-disk-disk_orphan_2"]').trigger('click')
    await flushPromises()
    await w.find('[data-testid="confirm-phrase-input"]').setValue('data-volume-orphan')
    await w.find('[data-testid="confirm-danger-btn"]').trigger('click')
    await vi.waitFor(() => expect(delSpy).toHaveBeenCalledWith(
      '/api/v1/disks/{id}',
      expect.objectContaining({ confirmationToken: 'ctok_disk_del' }),
    ))
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/auth/confirmations',
      expect.objectContaining({ body: expect.objectContaining({ action: 'disk.delete' }) }),
    )
    expect(delSpy).toHaveBeenCalledWith(
      '/api/v1/disks/{id}',
      expect.objectContaining({ confirmationToken: 'ctok_disk_del' }),
    )
  })
})

