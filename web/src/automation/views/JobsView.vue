<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import AutomationModal from '../components/AutomationModal.vue'
import AutomationSubnav from '../components/AutomationSubnav.vue'
import { automationApi, ensureRecentReauth } from '../api'
import '../automation.css'
import {
  ALL_JOB_STATUSES,
  canCancelJobStatus,
  canResolveUnknownJobStatus,
  canRetryJobStatus,
  extractPriorityLane,
  formatUtcDateTime,
  JOB_STATUS_META,
  PRIORITY_LANE_OPTIONS,
  type JobStatus,
} from '../helpers'

const route = useRoute()
const auth = useAuthStore()

const activeTab = ref<'jobs' | 'batches'>('jobs')
const loading = ref(true)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const sseUpdateAnnouncement = ref('')

const jobs = ref<ApiSchemas['JobSummary'][]>([])
const batches = ref<ApiSchemas['BatchSummary'][]>([])
const instances = ref<ApiSchemas['InstanceSummary'][]>([])
const maintenanceStatus = ref<ApiSchemas['MaintenanceStatus'] | null>(null)

const statusFilter = ref<'all' | JobStatus>('all')
const laneFilter = ref<string>('all')
const targetFilter = ref<string>('')
const accountFilter = ref<string>('all')
const batchFilter = ref<string>('')

// Batch detail drawer/modal
const selectedBatch = ref<ApiSchemas['BatchDetail'] | null>(null)
const batchDetailBusy = ref(false)

// Resolve unknown modal (super_admin only)
const resolveModalOpen = ref(false)
const resolveBusy = ref(false)
const resolvingJob = ref<ApiSchemas['JobSummary'] | null>(null)
const resolveForm = reactive<{
  resolution: ApiSchemas['ResolveUnknownJobRequest']['resolution']
  note: string
}>({
  resolution: 'reconcile_from_cloud',
  note: '',
})
const resolveFormError = ref('')

const isReadonly = computed(() => auth.isReadonly.value)
const isAdmin = computed(() => auth.isSuperAdmin.value)
const canWrite = computed(() => !isReadonly.value && Boolean(auth.state.user))
const maintenanceModeActive = computed(() => Boolean(maintenanceStatus.value?.enabled))

const instanceById = computed(() => {
  const map = new Map<string, ApiSchemas['InstanceSummary']>()
  for (const inst of instances.value) {
    map.set(inst.id, inst)
  }
  return map
})

const accountOptions = computed(() => {
  const set = new Set<string>()
  for (const inst of instances.value) {
    if (inst.account_alias) set.add(inst.account_alias)
  }
  return Array.from(set).sort()
})

const statusCounts = computed(() => {
  const counts: Record<JobStatus, number> = {
    queued: 0,
    running: 0,
    waiting_cloud: 0,
    waiting_verification: 0,
    retrying: 0,
    succeeded: 0,
    failed: 0,
    cancelled: 0,
    unknown_outcome: 0,
  }
  for (const j of jobs.value) {
    counts[j.status] = (counts[j.status] ?? 0) + 1
  }
  return counts
})

const filteredJobs = computed(() => {
  const tq = targetFilter.value.trim().toLowerCase()
  const bq = batchFilter.value.trim().toLowerCase()
  return jobs.value.filter((j) => {
    if (statusFilter.value !== 'all' && j.status !== statusFilter.value) return false
    if (laneFilter.value !== 'all') {
      const lane = extractPriorityLane(j)
      if (lane !== laneFilter.value) return false
    }
    if (tq) {
      const alias = j.target_id ? instanceById.value.get(j.target_id)?.alias ?? '' : ''
      const hay = `${j.target_id || ''} ${alias} ${j.id} ${j.job_type}`.toLowerCase()
      if (!hay.includes(tq)) return false
    }
    if (bq && !(j.batch_id || '').toLowerCase().includes(bq)) {
      return false
    }
    if (accountFilter.value !== 'all') {
      const inst = j.target_id ? instanceById.value.get(j.target_id) : undefined
      if (!inst || inst.account_alias !== accountFilter.value) return false
    }
    return true
  })
})

async function loadData() {
  loading.value = true
  localError.value = null
  try {
    const query: {
      limit: number
      status?: JobStatus
      target_id?: string
      batch_id?: string
    } = { limit: 100 }
    if (statusFilter.value !== 'all') query.status = statusFilter.value
    if (targetFilter.value.trim()) query.target_id = targetFilter.value.trim()
    if (batchFilter.value.trim()) query.batch_id = batchFilter.value.trim()

    const [jobsRes, batchesRes, instRes, maintRes] = await Promise.all([
      automationApi.listJobs(query),
      automationApi.listBatches({ limit: 50 }).catch(() => ({
        items: [] as ApiSchemas['BatchSummary'][],
      })),
      automationApi.listInstances({ limit: 100 }).catch(() => ({
        items: [] as ApiSchemas['InstanceSummary'][],
      })),
      isAdmin.value ? automationApi.getMaintenanceStatus().catch(() => null) : Promise.resolve(null),
    ])

    jobs.value = jobsRes.items
    batches.value = batchesRes.items
    instances.value = instRes.items
    maintenanceStatus.value = maintRes
    updatedAt.value = new Date().toISOString()
    auth.markDataFresh(updatedAt.value)
  } catch (err) {
    localError.value =
      err instanceof ApiError
        ? err
        : new ApiError({
            status: 500,
            code: 'LOAD_JOBS_FAILED',
            message: '加载任务队列失败',
            requestId: '',
            retryable: true,
          })
  } finally {
    loading.value = false
  }
}

async function handleCancelJob(job: ApiSchemas['JobSummary']) {
  if (!canWrite.value || !canCancelJobStatus(job.status)) return
  localError.value = null
  try {
    await automationApi.cancelJob(job.id)
    notice.value = `已取消任务 ${job.id}`
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

async function handleRetryJob(job: ApiSchemas['JobSummary']) {
  if (!canWrite.value || maintenanceModeActive.value || !canRetryJobStatus(job.status)) return
  localError.value = null
  try {
    const accepted = await automationApi.retryJob(job.id)
    notice.value = `已重新入队重试任务（${accepted.job_id || accepted.status_url}）`
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

function openResolveUnknownModal(job: ApiSchemas['JobSummary']) {
  if (!isAdmin.value) return
  resolvingJob.value = job
  resolveForm.resolution = 'reconcile_from_cloud'
  resolveForm.note = ''
  resolveFormError.value = ''
  resolveModalOpen.value = true
}

async function submitResolveUnknown() {
  if (!resolvingJob.value || !isAdmin.value) return
  resolveFormError.value = ''
  const note = resolveForm.note.trim()
  if (!note || note.length > 500) {
    resolveFormError.value = '请填写 1 ~ 500 字的核验说明'
    return
  }

  resolveBusy.value = true
  localError.value = null
  try {
    const ok = await ensureRecentReauth(`人工核验解决任务 ${resolvingJob.value.id}`)
    if (!ok) {
      resolveBusy.value = false
      return
    }
    await automationApi.resolveUnknownJob(resolvingJob.value.id, {
      resolution: resolveForm.resolution,
      note,
    })
    notice.value = `已核验解决任务 ${resolvingJob.value.id}（方式：${resolveForm.resolution}）`
    resolveModalOpen.value = false
    resolvingJob.value = null
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  } finally {
    resolveBusy.value = false
  }
}

async function inspectBatch(batch: ApiSchemas['BatchSummary']) {
  batchDetailBusy.value = true
  localError.value = null
  try {
    selectedBatch.value = await automationApi.getBatch(batch.id)
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  } finally {
    batchDetailBusy.value = false
  }
}

async function handleCancelBatchPending(batch: ApiSchemas['BatchSummary']) {
  if (!canWrite.value) return
  localError.value = null
  try {
    await automationApi.cancelBatchPending(batch.id)
    notice.value = `已取消批次 ${batch.id} 中所有待执行子任务`
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

async function handleRetryBatchFailed(batch: ApiSchemas['BatchSummary']) {
  if (!canWrite.value || maintenanceModeActive.value) return
  localError.value = null
  try {
    const accepted = await automationApi.retryBatchFailed(batch.id)
    notice.value = `已仅重试批次 ${batch.id} 的失败项（${accepted.batch_id || accepted.status_url}）`
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

function targetDisplay(job: ApiSchemas['JobSummary']): string {
  if (!job.target_id) return '—'
  const inst = instanceById.value.get(job.target_id)
  return inst ? `${inst.alias} (${inst.account_alias})` : job.target_id
}

function cancelDisabledReason(job: ApiSchemas['JobSummary']): string | undefined {
  if (!canWrite.value) return undefined
  if (job.status === 'running' || job.status === 'waiting_cloud') {
    return '任务已进入不可撤销的云端执行/轮询阶段，请等待完成或核验'
  }
  if (!canCancelJobStatus(job.status)) {
    return '当前任务状态不可取消'
  }
  return undefined
}

function retryDisabledReason(job: ApiSchemas['JobSummary']): string | undefined {
  if (!canWrite.value) return undefined
  if (maintenanceModeActive.value) {
    return '系统当前处于维护模式，已禁止发起重试变更'
  }
  if (!canRetryJobStatus(job.status)) {
    return '仅失败（failed）状态的任务允许人工重试'
  }
  return undefined
}

function resolveDisabledReason(job: ApiSchemas['JobSummary']): string | undefined {
  if (!isAdmin.value) {
    return '仅超级管理员可执行 unknown_outcome / 待复核人工核验解决'
  }
  if (!canResolveUnknownJobStatus(job.status)) {
    return '仅结果未知（unknown_outcome）或待复核（waiting_verification）任务需要核验'
  }
  return undefined
}

let unsubscribeSse: (() => void) | null = null

watch(
  () => route.query,
  (q) => {
    if (typeof q.target_id === 'string') targetFilter.value = q.target_id
    if (typeof q.batch_id === 'string') batchFilter.value = q.batch_id
  },
  { immediate: true },
)

onMounted(() => {
  void loadData()
  unsubscribeSse = auth.subscribeSseEvents((evt) => {
    if (
      evt.event_type === 'job.updated' ||
      evt.event_type === 'batch.updated' ||
      evt.event_type === 'resync_required'
    ) {
      sseUpdateAnnouncement.value = `收到实时事件 ${evt.event_type}，正在刷新任务队列`
      void loadData()
    }
  })
})

onBeforeUnmount(() => {
  unsubscribeSse?.()
  unsubscribeSse = null
})
</script>

<template>
  <section class="cp-auto-page" data-testid="jobs-view">
    <AutomationSubnav />

    <header class="cp-auto-header">
      <div class="cp-auto-title-group">
        <DataFreshnessBadge :updated-at="updatedAt" label="任务队列" />
        <h1>持久化任务队列与批量操作</h1>
        <p class="cp-auto-subtitle">
          覆盖 9 种任务状态生命周期，支持 SSE 实时刷新、按状态/优先级/目标/账号筛选、安全取消/重试与管理员 <code>unknown_outcome</code> 核验。
        </p>
      </div>
      <div class="cp-auto-actions">
        <button type="button" class="cp-btn" data-testid="refresh-jobs-btn" :disabled="loading" @click="loadData">
          刷新
        </button>
      </div>
    </header>

    <div class="sr-only" aria-live="polite" data-testid="jobs-sse-live">{{ sseUpdateAnnouncement }}</div>

    <div
      v-if="maintenanceModeActive"
      class="cp-notice-box cp-notice-danger"
      role="alert"
      data-testid="maintenance-mode-banner"
    >
      <strong>系统处于维护模式（OPS-02）：</strong>
      {{ maintenanceStatus?.reason || '管理员已开启维护模式，新变更任务与重试操作已暂停。' }}
    </div>

    <ErrorBanner :error="localError" allow-retry :retrying="loading" @dismiss="localError = null" @retry="loadData" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="jobs-notice">
      {{ notice }}
    </div>

    <div class="cp-tabs" role="tablist" aria-label="任务队列与批量视图切换">
      <button
        type="button"
        role="tab"
        :aria-selected="activeTab === 'jobs'"
        class="cp-auto-tab"
        :class="{ active: activeTab === 'jobs' }"
        data-testid="tab-jobs"
        @click="activeTab = 'jobs'"
      >
        持久化任务队列 ({{ jobs.length }})
      </button>
      <button
        type="button"
        role="tab"
        :aria-selected="activeTab === 'batches'"
        class="cp-auto-tab"
        :class="{ active: activeTab === 'batches' }"
        data-testid="tab-batches"
        @click="activeTab = 'batches'"
      >
        批量操作记录 ({{ batches.length }})
      </button>
    </div>

    <template v-if="activeTab === 'jobs'">
      <!-- 9 JobStatus filter pills -->
      <div class="cp-card">
        <div class="cp-status-pills" role="group" aria-label="按任务状态筛选" style="margin-bottom: 12px">
          <button
            type="button"
            class="cp-status-pill"
            :class="{ active: statusFilter === 'all' }"
            data-testid="status-pill-all"
            @click="statusFilter = 'all'"
          >
            全部 ({{ jobs.length }})
          </button>
          <button
            v-for="st in ALL_JOB_STATUSES"
            :key="st"
            type="button"
            class="cp-status-pill"
            :class="{ active: statusFilter === st }"
            :data-testid="`status-pill-${st}`"
            @click="statusFilter = st"
          >
            <span aria-hidden="true">{{ JOB_STATUS_META[st].icon }}</span>
            <span>{{ JOB_STATUS_META[st].label }} ({{ statusCounts[st] }})</span>
          </button>
        </div>

        <div class="cp-filter-bar">
          <div class="cp-filter-item">
            <label for="job-status-select">状态筛选</label>
            <select id="job-status-select" v-model="statusFilter" class="cp-select" data-testid="job-status-select">
              <option value="all">全部状态</option>
              <option v-for="st in ALL_JOB_STATUSES" :key="st" :value="st">
                {{ JOB_STATUS_META[st].label }} ({{ st }})
              </option>
            </select>
          </div>
          <div class="cp-filter-item">
            <label for="job-lane-select">优先级通道</label>
            <select id="job-lane-select" v-model="laneFilter" class="cp-select" data-testid="job-lane-select">
              <option v-for="opt in PRIORITY_LANE_OPTIONS" :key="opt.value" :value="opt.value">
                {{ opt.label }}
              </option>
            </select>
          </div>
          <div class="cp-filter-item">
            <label for="job-target-input">目标实例 / 任务 ID</label>
            <input
              id="job-target-input"
              v-model="targetFilter"
              type="search"
              class="cp-input"
              placeholder="输入目标实例 ID 或别名…"
              data-testid="job-target-filter"
            />
          </div>
          <div class="cp-filter-item">
            <label for="job-account-select">云账号别名</label>
            <select id="job-account-select" v-model="accountFilter" class="cp-select" data-testid="job-account-select">
              <option value="all">全部账号</option>
              <option v-for="acc in accountOptions" :key="acc" :value="acc">{{ acc }}</option>
            </select>
          </div>
        </div>
      </div>

      <div v-if="loading" class="cp-card" aria-busy="true">
        <div class="cp-skeleton-line" style="width: 70%; margin-bottom: 10px" />
        <div class="cp-skeleton-line" style="width: 90%" />
      </div>

      <div v-else-if="filteredJobs.length === 0" class="cp-card cp-empty-state" data-testid="jobs-empty">
        <p>暂无符合筛选条件的任务。</p>
      </div>

      <template v-else>
        <div class="cp-card cp-table-wrap">
          <table class="cp-table" data-testid="jobs-table">
            <thead>
              <tr>
                <th>任务 ID / 类型</th>
                <th>状态</th>
                <th>目标与代次</th>
                <th>尝试次数 / 下次重试</th>
                <th>云端操作 ID / 错误</th>
                <th>时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="job in filteredJobs" :key="job.id" :data-testid="`job-row-${job.id}`">
                <td>
                  <RouterLink :to="`/automation/jobs/${encodeURIComponent(job.id)}`">
                    <strong>{{ job.job_type }}</strong>
                  </RouterLink>
                  <div class="cp-field-help"><code>{{ job.id }}</code></div>
                  <div v-if="job.batch_id" class="cp-field-help">批次：<code>{{ job.batch_id }}</code></div>
                </td>
                <td>
                  <span :class="JOB_STATUS_META[job.status].badgeClass" :data-testid="`job-status-${job.id}`">
                    <span aria-hidden="true">{{ JOB_STATUS_META[job.status].icon }}</span>
                    {{ JOB_STATUS_META[job.status].label }}
                  </span>
                </td>
                <td>
                  <div>{{ targetDisplay(job) }}</div>
                  <div v-if="job.target_generation != null" class="cp-field-help">
                    代次 gen={{ job.target_generation }}
                  </div>
                </td>
                <td>
                  <div>{{ job.attempt_count }} / {{ job.max_attempts }}</div>
                  <div v-if="job.next_retry_at" class="cp-field-help">
                    重试：{{ formatUtcDateTime(job.next_retry_at) }}
                  </div>
                </td>
                <td>
                  <code v-if="job.cloud_operation_id">{{ job.cloud_operation_id }}</code>
                  <span v-else class="cp-field-help">—</span>
                  <div v-if="job.error_code || job.error_message" class="cp-field-error">
                    {{ job.error_code }}: {{ job.error_message }}
                  </div>
                </td>
                <td>
                  <div>创建：{{ formatUtcDateTime(job.created_at) }}</div>
                  <div class="cp-field-help">更新：{{ formatUtcDateTime(job.updated_at) }}</div>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <RouterLink
                      :to="`/automation/jobs/${encodeURIComponent(job.id)}`"
                      class="cp-btn cp-btn-sm"
                      :data-testid="`job-detail-link-${job.id}`"
                    >
                      详情
                    </RouterLink>

                    <DisabledActionHint
                      :id="`cancel-job-${job.id}`"
                      :disabled="!canWrite || !canCancelJobStatus(job.status)"
                      :reason-code="!canWrite ? 'READONLY_OR_INSUFFICIENT_SCOPE' : undefined"
                      :reason="cancelDisabledReason(job)"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :data-testid="`cancel-job-${job.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="handleCancelJob(job)"
                        >
                          取消
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      :id="`retry-job-${job.id}`"
                      :disabled="!canWrite || maintenanceModeActive || !canRetryJobStatus(job.status)"
                      :reason-code="!canWrite ? 'READONLY_OR_INSUFFICIENT_SCOPE' : undefined"
                      :reason="retryDisabledReason(job)"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-primary"
                          :data-testid="`retry-job-${job.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="handleRetryJob(job)"
                        >
                          重试
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      v-if="canResolveUnknownJobStatus(job.status)"
                      :id="`resolve-job-${job.id}`"
                      :disabled="!isAdmin"
                      :reason="resolveDisabledReason(job)"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-warning"
                          :data-testid="`resolve-unknown-job-${job.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="openResolveUnknownModal(job)"
                        >
                          核验解决
                        </button>
                      </template>
                    </DisabledActionHint>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards" data-testid="jobs-mobile-cards">
          <article v-for="job in filteredJobs" :key="job.id" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ job.job_type }}</strong>
              <span :class="JOB_STATUS_META[job.status].badgeClass">
                {{ JOB_STATUS_META[job.status].icon }} {{ JOB_STATUS_META[job.status].label }}
              </span>
            </div>
            <div class="cp-mobile-card-row">
              <span>目标</span>
              <span>{{ targetDisplay(job) }}</span>
            </div>
            <div class="cp-row-actions">
              <RouterLink :to="`/automation/jobs/${encodeURIComponent(job.id)}`" class="cp-btn cp-btn-sm">
                详情
              </RouterLink>
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :disabled="!canWrite || !canCancelJobStatus(job.status)"
                @click="handleCancelJob(job)"
              >
                取消
              </button>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-primary"
                :disabled="!canWrite || maintenanceModeActive || !canRetryJobStatus(job.status)"
                @click="handleRetryJob(job)"
              >
                重试
              </button>
            </div>
          </article>
        </div>
      </template>
    </template>

    <!-- Batches Tab -->
    <template v-else>
      <div v-if="batches.length === 0" class="cp-card cp-empty-state" data-testid="batches-empty">
        <p>暂无批量操作记录。</p>
      </div>
      <div v-else class="cp-card cp-table-wrap">
        <table class="cp-table" data-testid="batches-table">
          <thead>
            <tr>
              <th>批次 ID / 动作</th>
              <th>总数 / 成功 / 失败 / 待处理 / 已取消</th>
              <th>创建时间</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="b in batches" :key="b.id" :data-testid="`batch-row-${b.id}`">
              <td>
                <strong>{{ b.action }}</strong>
                <div class="cp-field-help"><code>{{ b.id }}</code></div>
              </td>
              <td>
                总 {{ b.total_count }} ·
                <span class="cp-badge cp-badge-success">成功 {{ b.succeeded_count }}</span> ·
                <span class="cp-badge cp-badge-danger">失败 {{ b.failed_count }}</span> ·
                <span class="cp-badge">待处理 {{ b.pending_count }}</span> ·
                <span class="cp-badge">取消 {{ b.cancelled_count }}</span>
              </td>
              <td>{{ formatUtcDateTime(b.created_at) }}</td>
              <td>
                <div class="cp-row-actions">
                  <button type="button" class="cp-btn cp-btn-sm" :data-testid="`inspect-batch-${b.id}`" @click="inspectBatch(b)">
                    查看明细
                  </button>
                  <DisabledActionHint
                    :id="`cancel-batch-${b.id}`"
                    :disabled="!canWrite || b.pending_count === 0"
                    :reason-code="!canWrite ? 'READONLY_OR_INSUFFICIENT_SCOPE' : undefined"
                    :reason="canWrite && b.pending_count === 0 ? '无待处理子任务' : undefined"
                  >
                    <template #default="{ describedBy, title, disabled }">
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm"
                        :data-testid="`cancel-batch-${b.id}`"
                        :disabled="disabled"
                        :aria-describedby="describedBy"
                        :title="title"
                        @click="handleCancelBatchPending(b)"
                      >
                        取消待处理
                      </button>
                    </template>
                  </DisabledActionHint>
                  <DisabledActionHint
                    :id="`retry-batch-${b.id}`"
                    :disabled="!canWrite || maintenanceModeActive || b.failed_count === 0"
                    :reason-code="!canWrite ? 'READONLY_OR_INSUFFICIENT_SCOPE' : undefined"
                    :reason="
                      canWrite && maintenanceModeActive
                        ? '维护模式下禁止批量重试'
                        : canWrite && b.failed_count === 0
                          ? '无失败项可重试'
                          : undefined
                    "
                  >
                    <template #default="{ describedBy, title, disabled }">
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-primary"
                        :data-testid="`retry-batch-${b.id}`"
                        :disabled="disabled"
                        :aria-describedby="describedBy"
                        :title="title"
                        @click="handleRetryBatchFailed(b)"
                      >
                        仅重试失败项
                      </button>
                    </template>
                  </DisabledActionHint>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>

    <!-- Batch Detail Modal -->
    <AutomationModal
      :open="Boolean(selectedBatch)"
      :title="`批量操作明细：${selectedBatch?.id || ''}`"
      @close="selectedBatch = null"
    >
      <div v-if="batchDetailBusy" aria-busy="true">正在加载批次明细…</div>
      <div v-else-if="selectedBatch">
        <p class="cp-field-help">
          动作：<strong>{{ selectedBatch.action }}</strong> · 创建于 {{ formatUtcDateTime(selectedBatch.created_at) }}
        </p>
        <table class="cp-table">
          <thead>
            <tr>
              <th>实例 ID</th>
              <th>状态</th>
              <th>关联任务</th>
              <th>结果/原因</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in selectedBatch.items" :key="item.instance_id">
              <td><code>{{ item.instance_id }}</code></td>
              <td>{{ item.status }}</td>
              <td>
                <RouterLink v-if="item.job_id" :to="`/automation/jobs/${encodeURIComponent(item.job_id)}`">
                  {{ item.job_id }}
                </RouterLink>
                <span v-else>—</span>
              </td>
              <td>{{ item.error_message || '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </AutomationModal>

    <!-- Resolve Unknown Outcome Modal (super_admin + 5-min reauth) -->
    <AutomationModal
      :open="resolveModalOpen"
      :title="`管理员人工核验解决：${resolvingJob?.id || ''}`"
      @close="resolveModalOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="submitResolveUnknown">
        <div class="cp-notice-box cp-notice-warning">
          <strong>防盲目重放规则（JOB-01）：</strong>
          结果未知任务在确认云端实际结果前绝不重放变更；提交核验将校验超级管理员身份及 5 分钟安全重认证。
        </div>
        <div v-if="resolveFormError" class="cp-notice-box cp-notice-danger" role="alert">
          {{ resolveFormError }}
        </div>
        <div class="cp-field-group">
          <label for="resolve-mode">核验裁决方式</label>
          <select id="resolve-mode" v-model="resolveForm.resolution" class="cp-select" data-testid="resolve-mode-select">
            <option value="reconcile_from_cloud">只读回查云端并同步状态（reconcile_from_cloud）</option>
            <option value="mark_succeeded">人工确认已成功（mark_succeeded）</option>
            <option value="mark_failed">人工确认已失败并释放预留（mark_failed）</option>
          </select>
        </div>
        <div class="cp-field-group">
          <label for="resolve-note">核验依据与操作备注（1 ~ 500 字）</label>
          <textarea
            id="resolve-note"
            v-model="resolveForm.note"
            rows="3"
            class="cp-textarea"
            required
            placeholder="例如：已在 AWS Lightsail 控制台核对 OperationId 与实例状态…"
            data-testid="resolve-note-input"
          />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="resolveModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-warning" data-testid="resolve-submit-btn" :disabled="resolveBusy">
            {{ resolveBusy ? '核验提交中…' : '提交人工核验' }}
          </button>
        </div>
      </form>
    </AutomationModal>
  </section>
</template>
