<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import AutomationModal from '../components/AutomationModal.vue'
import AutomationSubnav from '../components/AutomationSubnav.vue'
import { automationApi, ensureRecentReauth } from '../api'
import '../automation.css'
import {
  canCancelJobStatus,
  canResolveUnknownJobStatus,
  canRetryJobStatus,
  extractPriorityLane,
  formatUtcDateTime,
  JOB_STATUS_META,
  mergeJobSseUpdate,
  shouldAcceptJobStatusUpdate,
  UNKNOWN_OUTCOME_NOTICE,
  type JobStatus,
} from '../helpers'

const route = useRoute()
const auth = useAuthStore()

const loading = ref(true)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const sseAnnouncement = ref('')

const job = ref<ApiSchemas['JobDetail'] | null>(null)
const maintenanceStatus = ref<ApiSchemas['MaintenanceStatus'] | null>(null)

const resolveModalOpen = ref(false)
const resolveBusy = ref(false)
const resolveFormError = ref('')
const resolveForm = reactive<{
  resolution: ApiSchemas['ResolveUnknownJobRequest']['resolution']
  note: string
}>({
  resolution: 'reconcile_from_cloud',
  note: '',
})

const jobId = computed(() => String(route.params.id || ''))
const isReadonly = computed(() => auth.isReadonly.value)
const isAdmin = computed(() => auth.isSuperAdmin.value)
const canWrite = computed(() => !isReadonly.value && Boolean(auth.state.user))
const maintenanceModeActive = computed(() => Boolean(maintenanceStatus.value?.enabled))

const seenSseEventIds = new Set<string>()
const MAX_SEEN_SSE_IDS = 200
let loadSeq = 0

function recordSseEventId(eventId: string | undefined): boolean {
  if (!eventId) return true
  if (seenSseEventIds.has(eventId)) return false
  if (seenSseEventIds.size >= MAX_SEEN_SSE_IDS) {
    const first = seenSseEventIds.values().next().value
    if (first !== undefined) seenSseEventIds.delete(first)
  }
  seenSseEventIds.add(eventId)
  return true
}

const priorityLane = computed(() => (job.value ? extractPriorityLane(job.value) : null))

const timelineSteps = computed(() => {
  if (!job.value) return []
  const j = job.value
  const cp = (j.checkpoint ?? {}) as Record<string, unknown>
  const stepName = typeof cp.step_name === 'string' ? cp.step_name : null
  const execVer = cp.execution_version !== undefined ? String(cp.execution_version) : null

  const steps: Array<{ title: string; time: string; detail: string; tone: string }> = [
    {
      title: '1. 任务入队 (Enqueued)',
      time: formatUtcDateTime(j.created_at),
      detail: `类型 ${j.job_type}${j.actor_user_id ? ` · 操作者 ${j.actor_user_id}` : ''}${priorityLane.value !== null ? ` · 通道 ${priorityLane.value}` : ''}`,
      tone: 'primary',
    },
    {
      title: '2. 最近检查点 (Checkpoint)',
      time: formatUtcDateTime(j.updated_at),
      detail: `尝试 ${j.attempt_count}/${j.max_attempts}${stepName ? ` · 步骤 ${stepName}` : ''}${execVer ? ` · exec_v${execVer}` : ''}`,
      tone: j.status === 'failed' || j.status === 'unknown_outcome' ? 'danger' : 'primary',
    },
  ]

  if (j.next_retry_at || j.deadline_at) {
    steps.push({
      title: '3. 重试与截止窗口',
      time: j.next_retry_at ? `下次重试：${formatUtcDateTime(j.next_retry_at)}` : `截止：${formatUtcDateTime(j.deadline_at)}`,
      detail: j.deadline_at ? `总截止时间：${formatUtcDateTime(j.deadline_at)}` : '按指数退避调度重试',
      tone: 'warning',
    })
  }

  steps.push({
    title: j.finished_at ? '4. 终态完成 (Terminal)' : '4. 当前生命周期状态',
    time: j.finished_at ? formatUtcDateTime(j.finished_at) : '进行中 / 待裁决',
    detail:
      j.status === 'unknown_outcome'
        ? UNKNOWN_OUTCOME_NOTICE
        : JOB_STATUS_META[j.status].label,
    tone:
      j.status === 'succeeded'
        ? 'success'
        : j.status === 'failed' || j.status === 'unknown_outcome'
          ? 'danger'
          : j.status === 'waiting_verification' || j.status === 'retrying'
            ? 'warning'
            : 'neutral',
  })

  return steps
})

function prettyJson(value: unknown): string {
  if (value === null || value === undefined) return '（无）'
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    return String(value)
  }
}

async function loadJob() {
  if (!jobId.value) return
  const seq = ++loadSeq
  loading.value = true
  localError.value = null
  try {
    const [detail, maint] = await Promise.all([
      automationApi.getJob(jobId.value),
      isAdmin.value ? automationApi.getMaintenanceStatus().catch(() => null) : Promise.resolve(null),
    ])
    if (seq !== loadSeq) return
    if (
      job.value &&
      job.value.id === detail.id &&
      !shouldAcceptJobStatusUpdate({
        currentStatus: job.value.status,
        incomingStatus: detail.status,
        currentUpdatedAt: job.value.updated_at,
        incomingUpdatedAt: detail.updated_at,
      })
    ) {
      maintenanceStatus.value = maint
      return
    }
    job.value = detail
    maintenanceStatus.value = maint
    updatedAt.value = new Date().toISOString()
    auth.markDataFresh(updatedAt.value)
  } catch (err) {
    if (seq !== loadSeq) return
    localError.value =
      err instanceof ApiError
        ? err
        : new ApiError({
            status: 500,
            code: 'LOAD_JOB_DETAIL_FAILED',
            message: '加载任务详情失败',
            requestId: '',
            retryable: true,
          })
  } finally {
    if (seq === loadSeq) {
      loading.value = false
    }
  }
}

async function handleCancel() {
  if (!job.value || !canWrite.value || !canCancelJobStatus(job.value.status)) return
  localError.value = null
  try {
    job.value = await automationApi.cancelJob(job.value.id)
    notice.value = `已取消任务 ${job.value.id}`
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

async function handleRetry() {
  if (!job.value || !canWrite.value || maintenanceModeActive.value || !canRetryJobStatus(job.value.status)) return
  localError.value = null
  try {
    const accepted = await automationApi.retryJob(job.value.id)
    notice.value = `已重新提交重试（${accepted.job_id || accepted.status_url}）`
    await loadJob()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

async function submitResolve() {
  if (!job.value || !isAdmin.value) return
  const note = resolveForm.note.trim()
  if (!note || note.length > 500) {
    resolveFormError.value = '请填写 1 ~ 500 字的核验说明'
    return
  }
  resolveFormError.value = ''
  resolveBusy.value = true
  localError.value = null
  try {
    const ok = await ensureRecentReauth(`人工核验解决任务 ${job.value.id}`)
    if (!ok) {
      resolveBusy.value = false
      return
    }
    job.value = await automationApi.resolveUnknownJob(job.value.id, {
      resolution: resolveForm.resolution,
      note,
    })
    notice.value = `已完成核验裁决（${resolveForm.resolution}）`
    resolveModalOpen.value = false
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  } finally {
    resolveBusy.value = false
  }
}

let unsubscribeSse: (() => void) | null = null

watch(jobId, () => {
  job.value = null
  seenSseEventIds.clear()
  void loadJob()
})

onMounted(() => {
  void loadJob()
  unsubscribeSse = auth.subscribeSseEvents((evt) => {
    if (!recordSseEventId(evt.event_id)) {
      return
    }
    if (evt.event_type === 'job.updated' || evt.event_type === 'resync_required') {
      const payload = (evt.payload || {}) as {
        job_id?: string
        status?: JobStatus
        updated_at?: string
        finished_at?: string | null
        error_code?: string | null
        error_message?: string | null
      }
      if (payload.job_id && payload.job_id !== jobId.value) {
        return
      }
      if (job.value && payload.status) {
        if (
          !shouldAcceptJobStatusUpdate({
            currentStatus: job.value.status,
            incomingStatus: payload.status,
            currentUpdatedAt: job.value.updated_at,
            incomingUpdatedAt: payload.updated_at ?? evt.occurred_at,
          })
        ) {
          return
        }
        job.value = mergeJobSseUpdate(job.value, {
          status: payload.status,
          updated_at: payload.updated_at ?? evt.occurred_at,
          finished_at: payload.finished_at,
          error_code: payload.error_code,
          error_message: payload.error_message,
        })
      }
      sseAnnouncement.value = `任务 ${jobId.value} 状态已通过 SSE 实时更新`
      void loadJob()
    }
  })
})

onBeforeUnmount(() => {
  unsubscribeSse?.()
  unsubscribeSse = null
})
</script>

<template>
  <section class="cp-page cp-auto-page" data-testid="job-detail-view">
    <PageHeader
      title="任务详情与检查点"
      back-to="/automation/jobs"
      back-label="持久化任务队列"
      :breadcrumb="jobId"
      :subtitle="`任务 ID：${jobId} · 支持刷新后断点续查与 SSE 实时状态更新`"
    >
      <template #badge>
        <span v-if="job" :class="JOB_STATUS_META[job.status].badgeClass" data-testid="job-detail-status">
          <CpIcon :name="JOB_STATUS_META[job.status].cpIcon" :size="14" />
          <span>{{ JOB_STATUS_META[job.status].label }}</span>
        </span>
      </template>
      <template #actions>
        <button
          type="button"
          class="cp-btn"
          data-testid="refresh-job-detail-btn"
          :disabled="loading"
          :aria-busy="loading"
          @click="loadJob"
        >
          <CpIcon name="refresh" :size="16" />
          <span>刷新</span>
        </button>
      </template>
    </PageHeader>

    <AutomationSubnav />

    <div class="sr-only" aria-live="polite" data-testid="job-detail-sse-live">{{ sseAnnouncement }}</div>

    <div v-if="maintenanceModeActive" class="cp-notice-box cp-notice-danger" role="alert">
      <strong>维护模式生效中：</strong>{{ maintenanceStatus?.reason || '系统已暂停变更类重试操作。' }}
    </div>

    <ErrorBanner :error="localError" allow-retry :retrying="loading" @dismiss="localError = null" @retry="loadJob" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite">
      {{ notice }}
    </div>

    <div v-if="loading && !job" class="cp-skeleton-card" aria-busy="true" aria-label="正在加载任务详情">
      <div class="cp-skeleton-line" style="width: 45%" />
      <div class="cp-skeleton-row" />
      <div class="cp-skeleton-row" />
    </div>

    <EmptyState
      v-else-if="!job"
      icon="info"
      title="未找到该任务或无权查看"
      description="该任务可能不存在或不属于当前授权范围，请返回任务队列重试。"
      data-testid="job-detail-empty"
    >
      <template #actions>
        <RouterLink to="/automation/jobs" class="cp-btn cp-btn-primary">返回任务队列</RouterLink>
      </template>
    </EmptyState>

    <template v-else>
      <div
        v-if="job.status === 'unknown_outcome'"
        class="cp-notice-box cp-notice-danger"
        role="alert"
        data-testid="unknown-outcome-notice"
      >
        <strong>{{ UNKNOWN_OUTCOME_NOTICE }}：</strong>
        非幂等云端调用超时或凭证状态变更，系统已冻结盲目重放。请先只读核对云端 OperationId 与资源实际状态后再由超级管理员执行核验裁决。
      </div>

      <div class="cp-card">
        <div class="cp-auto-header" style="margin-bottom: 14px">
          <div>
            <h2 style="margin: 0; font-size: 20px; font-weight: 700">{{ job.job_type }}</h2>
            <p class="cp-field-help" style="margin-top: 4px">
              目标：<code class="cp-mono">{{ job.target_type || '—' }}</code> / <code class="cp-mono">{{ job.target_id || '—' }}</code>
              <span v-if="job.target_generation != null" class="cp-num">（代次 gen={{ job.target_generation }}）</span>
              <span v-if="job.batch_id">
                · 所属批次：
                <RouterLink :to="`/automation/jobs?batch_id=${encodeURIComponent(job.batch_id)}`" style="color: var(--cp-primary); font-weight: 600">
                  {{ job.batch_id }}
                </RouterLink>
              </span>
            </p>
          </div>
          <div class="cp-row-actions">
            <DisabledActionHint
              id="detail-cancel-job"
              :disabled="!canWrite || !canCancelJobStatus(job.status)"
              :reason-code="!canWrite ? 'READONLY_OR_INSUFFICIENT_SCOPE' : undefined"
              :reason="canWrite && !canCancelJobStatus(job.status) ? '当前状态不可取消' : undefined"
            >
              <template #default="{ describedBy, title, disabled }">
                <button
                  type="button"
                  class="cp-btn"
                  data-testid="detail-cancel-btn"
                  :disabled="disabled"
                  :aria-describedby="describedBy"
                  :title="title"
                  @click="handleCancel"
                >
                  取消任务
                </button>
              </template>
            </DisabledActionHint>

            <DisabledActionHint
              id="detail-retry-job"
              :disabled="!canWrite || maintenanceModeActive || !canRetryJobStatus(job.status)"
              :reason-code="!canWrite ? 'READONLY_OR_INSUFFICIENT_SCOPE' : undefined"
              :reason="
                canWrite && maintenanceModeActive
                  ? '维护模式下禁止重试'
                  : canWrite && !canRetryJobStatus(job.status)
                    ? '仅失败任务可重试'
                    : undefined
              "
            >
              <template #default="{ describedBy, title, disabled }">
                <button
                  type="button"
                  class="cp-btn cp-btn-primary"
                  data-testid="detail-retry-btn"
                  :disabled="disabled"
                  :aria-describedby="describedBy"
                  :title="title"
                  @click="handleRetry"
                >
                  人工重试
                </button>
              </template>
            </DisabledActionHint>

            <DisabledActionHint
              v-if="canResolveUnknownJobStatus(job.status)"
              id="detail-resolve-job"
              :disabled="!isAdmin"
              reason="仅超级管理员可执行 unknown_outcome / 待复核人工核验"
            >
              <template #default="{ describedBy, title, disabled }">
                <button
                  type="button"
                  class="cp-btn cp-btn-warning"
                  data-testid="detail-resolve-btn"
                  :disabled="disabled"
                  :aria-describedby="describedBy"
                  :title="title"
                  @click="resolveModalOpen = true"
                >
                  管理员核验解决
                </button>
              </template>
            </DisabledActionHint>
          </div>
        </div>

        <div class="cp-grid-4" style="margin-bottom: 16px">
          <div class="cp-kpi-card">
            <div class="cp-kpi-label">尝试次数</div>
            <div class="cp-kpi-value cp-num">{{ job.attempt_count }} / {{ job.max_attempts }}</div>
          </div>
          <div class="cp-kpi-card">
            <div class="cp-kpi-label">云端操作 ID</div>
            <div style="font-size: 13px; margin-top: 8px; overflow-wrap: anywhere">
              <code class="cp-mono">{{ job.cloud_operation_id || '—' }}</code>
            </div>
          </div>
          <div class="cp-kpi-card">
            <div class="cp-kpi-label">下次重试时间</div>
            <div class="cp-num" style="font-size: 14px; font-weight: 600; margin-top: 8px">
              {{ formatUtcDateTime(job.next_retry_at) }}
            </div>
          </div>
          <div class="cp-kpi-card">
            <div class="cp-kpi-label">总截止时间</div>
            <div class="cp-num" style="font-size: 14px; font-weight: 600; margin-top: 8px">
              {{ formatUtcDateTime(job.deadline_at) }}
            </div>
          </div>
        </div>

        <div
          v-if="job.error_code || job.error_message"
          class="cp-notice-box cp-notice-danger"
          data-testid="job-error-cause"
          style="margin-bottom: 16px"
        >
          <strong>错误原因（{{ job.error_code || 'ERR' }}）：</strong>{{ job.error_message }}
        </div>

        <dl class="cp-kv-list" data-testid="job-kv-summary">
          <div class="cp-kv-item">
            <dt>创建时间</dt>
            <dd class="cp-num">{{ formatUtcDateTime(job.created_at) }}</dd>
          </div>
          <div class="cp-kv-item">
            <dt>最近更新时间</dt>
            <dd class="cp-num">{{ formatUtcDateTime(job.updated_at) }}</dd>
          </div>
          <div class="cp-kv-item">
            <dt>完成时间</dt>
            <dd class="cp-num">{{ formatUtcDateTime(job.finished_at) }}</dd>
          </div>
          <div class="cp-kv-item">
            <dt>执行优先级通道</dt>
            <dd class="cp-num">{{ priorityLane !== null ? `通道 ${priorityLane}` : '—' }}</dd>
          </div>
        </dl>
      </div>

      <!-- Object lifecycle timeline -->
      <div class="cp-card" data-testid="job-timeline-card">
        <h3 style="margin: 0 0 12px; font-size: 16px; font-weight: 700">任务执行时间线</h3>
        <ol class="cp-tier-list">
          <li v-for="step in timelineSteps" :key="step.title" class="cp-tier-item">
            <div style="display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px">
              <strong>{{ step.title }}</strong>
              <span class="cp-field-help cp-num">{{ step.time }}</span>
            </div>
            <div class="cp-field-help" style="margin-top: 4px">{{ step.detail }}</div>
          </li>
        </ol>
      </div>

      <div class="cp-grid-3">
        <div class="cp-card">
          <h3 style="margin: 0 0 8px; font-size: 15px">步骤输入引用 (input_refs)</h3>
          <pre class="cp-code-box" data-testid="job-input-refs">{{ prettyJson(job.input_refs) }}</pre>
        </div>
        <div class="cp-card">
          <h3 style="margin: 0 0 8px; font-size: 15px">持久化检查点 (checkpoint)</h3>
          <pre class="cp-code-box" data-testid="job-checkpoint">{{ prettyJson(job.checkpoint) }}</pre>
        </div>
        <div class="cp-card">
          <h3 style="margin: 0 0 8px; font-size: 15px">云端返回结果 (cloud_result)</h3>
          <pre class="cp-code-box" data-testid="job-cloud-result">{{ prettyJson(job.cloud_result) }}</pre>
        </div>
      </div>
    </template>

    <AutomationModal
      :open="resolveModalOpen"
      :title="`管理员人工核验解决：${job?.id || ''}`"
      @close="resolveModalOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="submitResolve">
        <div class="cp-notice-box cp-notice-warning">
          <strong>{{ UNKNOWN_OUTCOME_NOTICE }}：</strong>
          提交核验将校验超级管理员身份及 5 分钟安全重认证。
        </div>
        <div v-if="resolveFormError" class="cp-notice-box cp-notice-danger" role="alert">{{ resolveFormError }}</div>
        <div class="cp-field-group">
          <label for="detail-resolve-mode">核验裁决方式</label>
          <select id="detail-resolve-mode" v-model="resolveForm.resolution" class="cp-select" data-testid="detail-resolve-mode-select">
            <option value="reconcile_from_cloud">reconcile_from_cloud（只读回查云端）</option>
            <option value="mark_succeeded">mark_succeeded（确认已成功）</option>
            <option value="mark_failed">mark_failed（确认已失败）</option>
          </select>
        </div>
        <div class="cp-field-group">
          <label for="detail-resolve-note">核验备注</label>
          <textarea id="detail-resolve-note" v-model="resolveForm.note" rows="3" class="cp-textarea" required data-testid="detail-resolve-note-input" />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="resolveModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-warning" data-testid="detail-resolve-submit-btn" :disabled="resolveBusy">
            {{ resolveBusy ? '提交中…' : '确认核验' }}
          </button>
        </div>
      </form>
    </AutomationModal>
  </section>
</template>
