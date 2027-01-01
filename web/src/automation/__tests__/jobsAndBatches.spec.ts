import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { apiClient, type ApiSchemas } from '@/api/client'
import { routes } from '@/router'
import { resetAuthStoreForTest, setAuthenticatedUser, startEventStream } from '@/shell/authStore'
import JobsView from '../views/JobsView.vue'
import JobDetailView from '../views/JobDetailView.vue'
import { ALL_JOB_STATUSES } from '../helpers'
import { MOCK_BATCHES, MOCK_INSTANCES, MOCK_JOBS, MOCK_USERS } from './fixtures'

function makeTestRouter(initialPath: string) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  void router.push(initialPath)
  return router
}

describe('JobsView & JobDetailView', () => {
  beforeEach(() => {
    resetAuthStoreForTest()
  })

  afterEach(() => {
    resetAuthStoreForTest()
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
    document.body.innerHTML = ''
  })

  it('JobsView renders all 9 JobStatus filters, enforces 3-role cancel/retry/resolve-unknown, maintenance mode, and batches', async () => {
    const router = makeTestRouter('/automation/jobs')
    await router.isReady()

    let maintenanceEnabled = false
    vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/jobs') {
        return {
          items: MOCK_JOBS,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/batches') {
        return {
          items: MOCK_BATCHES,
          pagination: { limit: 50, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/instances') {
        return {
          items: MOCK_INSTANCES,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/system/maintenance') {
        return {
          enabled: maintenanceEnabled,
          reason: maintenanceEnabled ? '例行数据库维护' : null,
          updated_at: '2026-12-31T10:00:00Z',
        } as never
      }
      if (path === '/api/v1/batches/{id}') {
        return {
          ...MOCK_BATCHES[0]!,
          items: [
            {
              instance_id: 'inst_dyn_1',
              status: 'succeeded',
              job_id: 'job_succeeded',
              error_message: null,
            },
          ],
        } as never
      }
      throw new Error(`Unexpected GET ${String(path)}`)
    })

    // 1. Readonly: all 9 status pills visible, cancel/retry/resolve disabled
    setAuthenticatedUser(MOCK_USERS.readonly)
    const roWrapper = mount(JobsView, { global: { plugins: [router] } })
    await flushPromises()
    for (const st of ALL_JOB_STATUSES) {
      expect(roWrapper.find(`[data-testid="status-pill-${st}"]`).exists()).toBe(true)
    }
    expect(
      (roWrapper.get('[data-testid="cancel-job-job_queued"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(
      (roWrapper.get('[data-testid="retry-job-job_failed"]').element as HTMLButtonElement).disabled,
    ).toBe(true)
    expect(
      (roWrapper.get('[data-testid="resolve-unknown-job-job_unknown"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    roWrapper.unmount()

    // 2. Member: can cancel queued, retry failed; CANNOT cancel running/waiting_cloud or resolve unknown_outcome
    setAuthenticatedUser(MOCK_USERS.member)
    const postSpy = vi.spyOn(apiClient, 'post').mockResolvedValue({
      job_id: 'job_retried',
      status: 'queued',
      status_url: '/api/v1/jobs/job_retried',
    } as never)

    const memWrapper = mount(JobsView, { global: { plugins: [router] } })
    await flushPromises()

    expect(
      (memWrapper.get('[data-testid="cancel-job-job_queued"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(false)
    expect(
      (memWrapper.get('[data-testid="cancel-job-job_running"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(
      (memWrapper.get('[data-testid="cancel-job-job_waiting_cloud"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(
      (memWrapper.get('[data-testid="retry-job-job_failed"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(false)
    expect(
      (memWrapper.get('[data-testid="resolve-unknown-job-job_unknown"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)

    await memWrapper.get('[data-testid="cancel-job-job_queued"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/jobs/{id}/cancel',
      expect.objectContaining({ params: { path: { id: 'job_queued' } } }),
    )

    await memWrapper.get('[data-testid="retry-job-job_failed"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/jobs/{id}/retry',
      expect.objectContaining({ params: { path: { id: 'job_failed' } } }),
    )

    // Filter by account
    await memWrapper.get('[data-testid="job-account-select"]').setValue('aws-dev')
    expect(memWrapper.find('[data-testid="job-row-job_queued"]').exists()).toBe(false)
    expect(memWrapper.find('[data-testid="job-row-job_failed"]').exists()).toBe(true)
    await memWrapper.get('[data-testid="job-account-select"]').setValue('all')

    // Batches tab
    await memWrapper.get('[data-testid="tab-batches"]').trigger('click')
    await flushPromises()
    expect(memWrapper.find('[data-testid="batch-row-batch_1"]').exists()).toBe(true)
    await memWrapper.get('[data-testid="retry-batch-batch_1"]').trigger('click')
    await flushPromises()
    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/batches/{id}/retry-failed',
      expect.objectContaining({ params: { path: { id: 'batch_1' } } }),
    )
    memWrapper.unmount()

    // 3. Super admin + maintenance mode active: retry blocked, resolve-unknown allowed
    maintenanceEnabled = true
    setAuthenticatedUser(MOCK_USERS.super_admin)
    const adminWrapper = mount(JobsView, {
      attachTo: document.body,
      global: { plugins: [router] },
    })
    await flushPromises()

    expect(adminWrapper.find('[data-testid="maintenance-mode-banner"]').exists()).toBe(true)
    expect(
      (adminWrapper.get('[data-testid="retry-job-job_failed"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(true)
    expect(
      (adminWrapper.get('[data-testid="resolve-unknown-job-job_unknown"]').element as HTMLButtonElement)
        .disabled,
    ).toBe(false)

    await adminWrapper.get('[data-testid="resolve-unknown-job-job_unknown"]').trigger('click')
    await adminWrapper.get('[data-testid="resolve-mode-select"]').setValue('mark_failed')
    await adminWrapper.get('[data-testid="resolve-note-input"]').setValue('已核实 AWS 操作未生效')
    await adminWrapper.get('[data-testid="resolve-submit-btn"]').trigger('click')
    await flushPromises()

    expect(postSpy).toHaveBeenCalledWith(
      '/api/v1/jobs/{id}/resolve-unknown',
      expect.objectContaining({
        params: { path: { id: 'job_unknown' } },
        body: { resolution: 'mark_failed', note: '已核实 AWS 操作未生效' },
      }),
    )
    adminWrapper.unmount()
  })

  it('JobsView & JobDetailView refresh live on SSE job.updated events', async () => {
    const listeners = new Map<string, (evt: MessageEvent) => void>()
    const mockSource = {
      onopen: null as (() => void) | null,
      onerror: null as (() => void) | null,
      addEventListener: vi.fn((type: string, cb: (evt: MessageEvent) => void) => {
        listeners.set(type, cb)
      }),
      close: vi.fn(),
    }
    vi.stubGlobal('EventSource', vi.fn(() => mockSource))

    setAuthenticatedUser(MOCK_USERS.member)
    startEventStream()
    mockSource.onopen?.()

    const detailJob: ApiSchemas['JobDetail'] = {
      ...MOCK_JOBS[0]!,
      actor_user_id: 'u_member',
      input_refs: { priority_lane: 2, instance_id: 'inst_dyn_1' },
      checkpoint: { step_name: 'aws_poll', execution_version: 2 },
      cloud_result: { status: 'InProgress' },
      deadline_at: '2026-12-31T10:30:00Z',
    }

    const getSpy = vi.spyOn(apiClient, 'get').mockImplementation(async (path) => {
      if (path === '/api/v1/jobs/{id}') {
        return detailJob as never
      }
      if (path === '/api/v1/jobs') {
        return {
          items: MOCK_JOBS,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/batches') {
        return {
          items: MOCK_BATCHES,
          pagination: { limit: 50, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      if (path === '/api/v1/instances') {
        return {
          items: MOCK_INSTANCES,
          pagination: { limit: 100, has_more: false, sort_by: 'created_at', sort_dir: 'desc' },
        } as never
      }
      return {} as never
    })

    const router = makeTestRouter('/automation/jobs/job_queued')
    await router.isReady()

    const detailWrapper = mount(JobDetailView, { global: { plugins: [router] } })
    await flushPromises()
    expect(detailWrapper.get('[data-testid="job-input-refs"]').text()).toContain('priority_lane')
    expect(detailWrapper.get('[data-testid="job-checkpoint"]').text()).toContain('aws_poll')

    const callsBefore = getSpy.mock.calls.length
    listeners.get('job.updated')?.({
      data: JSON.stringify({
        event_id: 'evt_1',
        event_type: 'job.updated',
        timestamp: '2026-12-31T10:00:10Z',
        payload: { job_id: 'job_queued', status: 'succeeded' },
      }),
      lastEventId: 'evt_1',
    } as MessageEvent)
    await flushPromises()

    expect(getSpy.mock.calls.length).toBeGreaterThan(callsBefore)
    expect(detailWrapper.get('[data-testid="job-detail-sse-live"]').text()).toContain('job_queued')
    detailWrapper.unmount()
  })
})
