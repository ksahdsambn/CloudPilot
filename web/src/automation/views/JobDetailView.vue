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
  canCancelJobStatus,
  canResolveUnknownJobStatus,
  canRetryJobStatus,
  formatUtcDateTime,
  JOB_STATUS_META,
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
  loading.value = true
  localError.value = null
  try {
    const [detail, maint] = await Promise.all([
      automationApi.getJob(jobId.value),
      isAdmin.value ? automationApi.getMaintenanceStatus().catch(() => null) : Promise.resolve(null),
    ])
    job.value = detail
    maintenanceStatus.value = maint
    updatedAt.value = new Date().toISOString()
    auth.markDataFresh(updatedAt.value)
  } catch (err) {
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
    loading.value = false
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
  void loadJob()
})

onMounted(() => {
  void loadJob()
  unsubscribeSse = auth.subscribeSseEvents((evt) => {
    if (evt.event_type === 'job.updated' || evt.event_type === 'resync_required') {
      const payload = evt.payload as Record<string, unknown> | undefined
      if (!payload?.job_id || payload.job_id === jobId.value) {
        sseAnnouncement.value = `任务 ${jobId.value} 状态已通过 SSE 实时更新`
        void loadJob()
      }
    }
  })
})

onBeforeUnmount(() => {
  unsubscribeSse?.()
  unsubscribeSse = null
})
</script>

<template>
  <section class="cp-auto-page" data-testid="job-detail-view">
    <AutomationSubnav />

    <header class="cp-auto-header">
      <div class="cp-auto-title-group">
        <DataFreshnessBadge :updated-at="updatedAt" label="任务检查点" />
        <h1>任务详情与检查点</h1>
        <p class="cp-auto-subtitle">
          任务 ID：<code>{{ jobId }}</code> · 支持刷新后断点续查与 SSE 实时状态更新
        </p>
      </div>
      <div class="cp-auto-actions">
        <RouterLink to="/automation/jobs" class="cp-btn" data-testid="back-to-jobs-link">
          ← 返回任务队列
        </RouterLink>
        <button type="button" class="cp-btn" data-testid="refresh-job-detail-btn" :disabled="loading" @click="loadJob">
          刷新
        </button>
      </div>
    </header>

    <div class="sr-only" aria-live="polite" data-testid="job-detail-sse-live">{{ sseAnnouncement }}</div>

    <div v-if="maintenanceModeActive" class="cp-notice-box cp-notice-danger" role="alert">
      <strong>维护模式生效中：</strong>{{ maintenanceStatus?.reason || '系统已暂停变更类重试操作。' }}
    </div>

    <ErrorBanner :error="localError" allow-retry :retrying="loading" @dismiss="localError = null" @retry="loadJob" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite">
      {{ notice }}
    </div>

    <div v-if="loading && !job" class="cp-card" aria-busy="true">
      <div class="cp-skeleton-line" style="width: 50%; margin-bottom: 10px" />
      <div class="cp-skeleton-line" style="width: 85%" />
    </div>

    <template v-else-if="job">
      <div class="cp-card">
        <div class="cp-auto-header" style="margin-bottom: 12px">
          <div>
            <h2 style="margin: 0; font-size: 18px">{{ job.job_type }}</h2>
            <p class="cp-field-help">
              目标：<code>{{ job.target_type || '—' }}</code> / <code>{{ job.target_id || '—' }}</code>
              <span v-if="job.target_generation != null">（代次 gen={{ job.target_generation }}）</span>
            </p>
          </div>
          <span :class="JOB_STATUS_META[job.status].badgeClass" data-testid="job-detail-status">
            <span aria-hidden="true">{{ JOB_STATUS_META[job.status].icon }}</span>
            {{ JOB_STATUS_META[job.status].label }}
          </span>
        </div>

        <div class="cp-grid-4" style="margin-bottom: 14px">
          <div class="cp-kpi-card">
            <div class="cp-kpi-label">尝试次数</div>
            <div class="cp-kpi-value">{{ job.attempt_count }} / {{ job.max_attempts }}</div>
          </div>
          <div class="cp-kpi-card">
            <div class="cp-kpi-label">云端操作 ID</div>
            <div style="font-size: 13px; margin-top: 6px"><code>{{ job.cloud_operation_id || '—' }}</code></div>
          </div>
          <div class="cp-kpi-card">
            <div class="cp-kpi-label">下次重试时刻</div>
            <div style="font-size: 13px; margin-top: 6px">{{ formatUtcDateTime(job.next_retry_at) }}</div>
          </div>
          <div class="cp-kpi-card">
            <div class="cp-kpi-label">总截止时刻</div>
            <div style="font-size: 13px; margin-top: 6px">{{ formatUtcDateTime(job.deadline_at) }}</div>
          </div>
        </div>

        <div v-if="job.error_code || job.error_message" class="cp-notice-box cp-notice-danger" style="margin-bottom: 14px">
          <strong>错误信息（{{ job.error_code || 'ERR' }}）：</strong>{{ job.error_message }}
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
        <div v-if="resolveFormError" class="cp-notice-box cp-notice-danger" role="alert">{{ resolveFormError }}</div>
        <div class="cp-field-group">
          <label for="detail-resolve-mode">核验裁决方式</label>
          <select id="detail-resolve-mode" v-model="resolveForm.resolution" class="cp-select">
            <option value="reconcile_from_cloud">reconcile_from_cloud（只读回查云端）</option>
            <option value="mark_succeeded">mark_succeeded（确认已成功）</option>
            <option value="mark_failed">mark_failed（确认已失败）</option>
          </select>
        </div>
        <div class="cp-field-group">
          <label for="detail-resolve-note">核验备注</label>
          <textarea id="detail-resolve-note" v-model="resolveForm.note" rows="3" class="cp-textarea" required />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="resolveModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-warning" :disabled="resolveBusy">
            {{ resolveBusy ? '提交中…' : '确认核验' }}
          </button>
        </div>
      </form>
    </AutomationModal>
  </section>
</template>
