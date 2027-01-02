<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import AutomationModal from '../components/AutomationModal.vue'
import AutomationSubnav from '../components/AutomationSubnav.vue'
import { acquireConfirmationToken, automationApi } from '../api'
import '../automation.css'
import {
  COMMON_TIMEZONES,
  formatInTimezone,
  formatUtcDateTime,
  fromDatetimeLocalValue,
  isValidIanaTimezone,
  SCHEDULE_ACTION_LABELS,
  SCHEDULE_KIND_LABELS,
  toDatetimeLocalValue,
  validateFiveFieldCron,
  type ScheduleActionKind,
  type ScheduleKind,
} from '../helpers'

const auth = useAuthStore()

const loading = ref(true)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const schedules = ref<ApiSchemas['ScheduleRule'][]>([])
const instances = ref<ApiSchemas['InstanceSummary'][]>([])

const searchText = ref('')
const kindFilter = ref<'all' | ScheduleKind>('all')
const actionFilter = ref<'all' | ScheduleActionKind>('all')
const statusFilter = ref<'all' | 'enabled' | 'paused'>('all')

const isReadonly = computed(() => auth.isReadonly.value)
const isAdmin = computed(() => auth.isSuperAdmin.value)
const canWrite = computed(() => !isReadonly.value && Boolean(auth.state.user))

// Create / Edit modal state
const formOpen = ref(false)
const formBusy = ref(false)
const editingSchedule = ref<ApiSchemas['ScheduleRule'] | null>(null)
const previewBusy = ref(false)
const previewResult = ref<ApiSchemas['SchedulePreviewResponse'] | null>(null)
const formError = ref('')

const form = reactive({
  name: '',
  kind: 'cron' as ScheduleKind,
  action: 'start' as ScheduleActionKind,
  cron_expr: '0 3 * * *',
  run_at_local: '',
  duration_minutes: 120,
  timezone: 'Asia/Shanghai',
  target_instance_ids: [] as string[],
  custom_target_ids: '',
  remind_before_text: '60,15',
  enabled: true,
})

// High-risk confirmation modal for expire_destroy
const expireDestroyConfirmOpen = ref(false)
const expireDestroyBusy = ref(false)
const pendingSchedulePayload = ref<ApiSchemas['CreateScheduleRequest'] | null>(null)

// Extend expiration modal
const extendOpen = ref(false)
const extendBusy = ref(false)
const extendingSchedule = ref<ApiSchemas['ScheduleRule'] | null>(null)
const extendForm = reactive({
  extend_minutes: 1440,
  reason: '',
})

// Delete confirmation modal
const deleteModalOpen = ref(false)
const deleteBusy = ref(false)
const deletingSchedule = ref<ApiSchemas['ScheduleRule'] | null>(null)

// Preview detail modal for an existing schedule
const inspectSchedule = ref<ApiSchemas['ScheduleRule'] | null>(null)
const inspectPreview = ref<ApiSchemas['SchedulePreviewResponse'] | null>(null)
const inspectBusy = ref(false)

const instanceById = computed(() => {
  const map = new Map<string, ApiSchemas['InstanceSummary']>()
  for (const inst of instances.value) {
    map.set(inst.id, inst)
  }
  return map
})

const filteredSchedules = computed(() => {
  const q = searchText.value.trim().toLowerCase()
  return schedules.value.filter((s) => {
    if (kindFilter.value !== 'all' && s.kind !== kindFilter.value) return false
    if (actionFilter.value !== 'all' && s.action !== actionFilter.value) return false
    if (statusFilter.value === 'enabled' && !s.enabled) return false
    if (statusFilter.value === 'paused' && s.enabled) return false
    if (q) {
      const targetText = s.target_instance_ids
        .map((id) => `${id} ${instanceById.value.get(id)?.alias ?? ''}`)
        .join(' ')
      const hay = `${s.name} ${s.id} ${s.timezone} ${targetText}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
})

const enabledCount = computed(() => schedules.value.filter((s) => s.enabled).length)
const expirationCount = computed(
  () =>
    schedules.value.filter(
      (s) => s.kind === 'expires_at' || s.action === 'expire_stop' || s.action === 'expire_destroy',
    ).length,
)

const cronValidation = computed(() => {
  if (form.kind !== 'cron') {
    return { valid: true }
  }
  return validateFiveFieldCron(form.cron_expr)
})

const timezoneValid = computed(() => isValidIanaTimezone(form.timezone))

const resolvedTargetIds = computed(() => {
  const set = new Set<string>(form.target_instance_ids)
  for (const part of form.custom_target_ids.split(',')) {
    const t = part.trim()
    if (t) set.add(t)
  }
  return Array.from(set)
})

const needsRunAt = computed(() => form.kind === 'one_shot' || form.kind === 'expires_at')
const needsDuration = computed(
  () => form.kind === 'after_create' || form.kind === 'after_runtime',
)
const needsCron = computed(
  () => form.kind === 'cron' || form.kind === 'daily' || form.kind === 'weekly',
)

const canExtendSchedule = (s: ApiSchemas['ScheduleRule']) =>
  s.kind === 'expires_at' ||
  s.kind === 'after_create' ||
  s.kind === 'after_runtime' ||
  s.action === 'expire_stop' ||
  s.action === 'expire_destroy'

function parseRemindMinutes(): number[] {
  return form.remind_before_text
    .split(',')
    .map((v) => Number(v.trim()))
    .filter((n) => Number.isInteger(n) && n > 0)
}

function buildSchedulePayload(): ApiSchemas['CreateScheduleRequest'] | null {
  formError.value = ''
  if (!form.name.trim()) {
    formError.value = '请填写排程名称'
    return null
  }
  if (!timezoneValid.value) {
    formError.value = `无效的 IANA 时区标识：${form.timezone}`
    return null
  }
  if (form.kind === 'cron' && !cronValidation.value.valid) {
    formError.value = cronValidation.value.error || 'Cron 表达式无效'
    return null
  }
  if (resolvedTargetIds.value.length === 0) {
    formError.value = '请至少选择一个目标实例'
    return null
  }
  let runAtIso: string | null = null
  if (needsRunAt.value) {
    runAtIso = fromDatetimeLocalValue(form.run_at_local)
    if (!runAtIso) {
      formError.value = '请填写有效的执行/到期时间'
      return null
    }
  }
  if (needsDuration.value && (!Number.isFinite(form.duration_minutes) || form.duration_minutes < 1)) {
    formError.value = '时长必须为大于 0 的整数分钟'
    return null
  }
  return {
    name: form.name.trim(),
    kind: form.kind,
    action: form.action,
    cron_expr: needsCron.value ? form.cron_expr.trim() || '0 3 * * *' : null,
    run_at: runAtIso,
    duration_minutes: needsDuration.value ? Math.trunc(form.duration_minutes) : null,
    timezone: form.timezone.trim(),
    target_instance_ids: resolvedTargetIds.value,
    remind_before_minutes: parseRemindMinutes(),
    enabled: form.enabled,
  }
}

async function loadData() {
  loading.value = true
  localError.value = null
  try {
    const [schedRes, instRes] = await Promise.all([
      automationApi.listSchedules({ limit: 100 }),
      automationApi.listInstances({ limit: 100 }).catch(() => ({
        items: [] as ApiSchemas['InstanceSummary'][],
      })),
    ])
    schedules.value = schedRes.items
    instances.value = instRes.items
    updatedAt.value = new Date().toISOString()
    auth.markDataFresh(updatedAt.value)
  } catch (err) {
    localError.value =
      err instanceof ApiError
        ? err
        : new ApiError({
            status: 500,
            code: 'LOAD_SCHEDULES_FAILED',
            message: '加载定时策略失败',
            requestId: '',
            retryable: true,
          })
  } finally {
    loading.value = false
  }
}

function openCreateModal() {
  editingSchedule.value = null
  previewResult.value = null
  formError.value = ''
  form.name = ''
  form.kind = 'cron'
  form.action = 'start'
  form.cron_expr = '0 3 * * *'
  form.run_at_local = toDatetimeLocalValue(new Date(Date.now() + 86400_000).toISOString())
  form.duration_minutes = 120
  form.timezone = auth.state.user?.timezone || 'Asia/Shanghai'
  form.target_instance_ids = instances.value[0] ? [instances.value[0].id] : []
  form.custom_target_ids = ''
  form.remind_before_text = '60,15'
  form.enabled = true
  formOpen.value = true
}

function openEditModal(item: ApiSchemas['ScheduleRule']) {
  editingSchedule.value = item
  previewResult.value = null
  formError.value = ''
  form.name = item.name
  form.kind = item.kind
  form.action = item.action
  form.cron_expr = item.cron_expr || '0 3 * * *'
  form.run_at_local = toDatetimeLocalValue(item.run_at)
  form.duration_minutes = item.duration_minutes ?? 120
  form.timezone = item.timezone || 'UTC'
  const knownIds = new Set(instances.value.map((i) => i.id))
  form.target_instance_ids = item.target_instance_ids.filter((id) => knownIds.has(id))
  form.custom_target_ids = item.target_instance_ids.filter((id) => !knownIds.has(id)).join(', ')
  form.remind_before_text = '60,15'
  form.enabled = item.enabled
  formOpen.value = true
}

async function runDryPreview() {
  const payload = buildSchedulePayload()
  if (!payload) return
  previewBusy.value = true
  localError.value = null
  try {
    previewResult.value = await automationApi.previewSchedule(payload)
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  } finally {
    previewBusy.value = false
  }
}

async function submitSchedule(confirmationToken?: string) {
  const payload = pendingSchedulePayload.value ?? buildSchedulePayload()
  if (!payload) return
  if (payload.action === 'expire_destroy' && !confirmationToken) {
    pendingSchedulePayload.value = payload
    expireDestroyConfirmOpen.value = true
    return
  }

  formBusy.value = true
  localError.value = null
  try {
    if (editingSchedule.value) {
      await automationApi.updateSchedule(editingSchedule.value.id, payload, confirmationToken)
      notice.value = `已更新排程「${payload.name}」（版本号已递增，旧排队触发已失效）`
    } else {
      await automationApi.createSchedule(payload, confirmationToken)
      notice.value = `已创建排程「${payload.name}」`
    }
    pendingSchedulePayload.value = null
    expireDestroyConfirmOpen.value = false
    formOpen.value = false
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  } finally {
    formBusy.value = false
    expireDestroyBusy.value = false
  }
}

async function confirmExpireDestroySchedule() {
  const payload = pendingSchedulePayload.value
  if (!payload) return
  expireDestroyBusy.value = true
  try {
    const resources: ApiSchemas['ResourceGenerationRef'][] = payload.target_instance_ids.map((id) => ({
      resource_type: 'instance',
      resource_id: id,
      generation: instanceById.value.get(id)?.generation ?? 1,
    }))
    const token = await acquireConfirmationToken({
      action: 'schedule.expire_destroy',
      actionLabel: `启用到期自动销毁排程「${payload.name}」`,
      resources,
      params: payload,
    })
    if (!token) {
      expireDestroyBusy.value = false
      return
    }
    await submitSchedule(token)
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
    expireDestroyBusy.value = false
  }
}

async function toggleScheduleEnabled(item: ApiSchemas['ScheduleRule']) {
  if (!canWrite.value) return
  localError.value = null
  try {
    if (item.enabled) {
      await automationApi.pauseSchedule(item.id)
      notice.value = `已暂停排程「${item.name}」`
    } else {
      await automationApi.resumeSchedule(item.id)
      notice.value = `已恢复排程「${item.name}」`
    }
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

async function handleRunNow(item: ApiSchemas['ScheduleRule']) {
  if (!canWrite.value || !item.enabled) return
  localError.value = null
  try {
    const accepted = await automationApi.runScheduleNow(item.id)
    notice.value = `已触发立即执行「${item.name}」（任务 ID：${accepted.job_id || accepted.status_url}）`
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

function openExtendModal(item: ApiSchemas['ScheduleRule']) {
  extendingSchedule.value = item
  extendForm.extend_minutes = 1440
  extendForm.reason = ''
  extendOpen.value = true
}

async function handleExtendSubmit() {
  if (!extendingSchedule.value) return
  extendBusy.value = true
  localError.value = null
  try {
    await automationApi.extendSchedule(extendingSchedule.value.id, {
      extend_minutes: Math.trunc(extendForm.extend_minutes),
      expected_version: extendingSchedule.value.version,
      reason: extendForm.reason.trim() || null,
    })
    notice.value = `已延长「${extendingSchedule.value.name}」有效期 ${extendForm.extend_minutes} 分钟（旧到期销毁已取消）`
    extendOpen.value = false
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  } finally {
    extendBusy.value = false
  }
}

function openDeleteModal(item: ApiSchemas['ScheduleRule']) {
  deletingSchedule.value = item
  deleteModalOpen.value = true
}

async function handleConfirmDelete() {
  if (!deletingSchedule.value) return
  deleteBusy.value = true
  localError.value = null
  try {
    await automationApi.deleteSchedule(deletingSchedule.value.id)
    notice.value = `已删除排程「${deletingSchedule.value.name}」并取消待执行任务`
    deleteModalOpen.value = false
    deletingSchedule.value = null
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  } finally {
    deleteBusy.value = false
  }
}

async function openInspectModal(item: ApiSchemas['ScheduleRule']) {
  inspectSchedule.value = item
  inspectPreview.value = null
  inspectBusy.value = true
  try {
    inspectPreview.value = await automationApi.previewSchedule({
      name: item.name,
      kind: item.kind,
      action: item.action,
      cron_expr: item.cron_expr ?? null,
      run_at: item.run_at ?? null,
      duration_minutes: item.duration_minutes ?? null,
      timezone: item.timezone,
      target_instance_ids: item.target_instance_ids,
      enabled: item.enabled,
    })
  } catch {
    inspectPreview.value = {
      timezone: item.timezone,
      next_runs_utc: item.next_runs_utc,
      next_runs_local: item.next_runs_local ?? [],
      dst_notes: [],
    }
  } finally {
    inspectBusy.value = false
  }
}

function formatTargets(ids: string[]): string {
  return ids.map((id) => instanceById.value.get(id)?.alias || id).join(', ')
}

const hasActiveFilters = computed(
  () =>
    searchText.value.trim() !== '' ||
    kindFilter.value !== 'all' ||
    actionFilter.value !== 'all' ||
    statusFilter.value !== 'all',
)

function clearFilters() {
  searchText.value = ''
  kindFilter.value = 'all'
  actionFilter.value = 'all'
  statusFilter.value = 'all'
}

onMounted(() => {
  void loadData()
})
</script>

<template>
  <section class="cp-page cp-auto-page" data-testid="schedules-view">
    <PageHeader
      title="定时与到期策略"
      :count="schedules.length"
      count-label="定时与到期策略总数"
      :subtitle="`按 IANA 时区与 UTC 双轨试算未来 5 次执行时刻。${isAdmin ? '（管理员可见全量排程）' : '（仅管理本人名下实例排程）'}`"
    >
      <template #actions>
        <button
          type="button"
          class="cp-btn"
          data-testid="refresh-schedules-btn"
          :disabled="loading"
          :aria-busy="loading"
          @click="loadData"
        >
          <CpIcon name="refresh" :size="16" />
          <span>刷新</span>
        </button>
        <DisabledActionHint
          id="create-schedule-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, title, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-primary"
              data-testid="open-create-schedule-btn"
              :disabled="disabled"
              :aria-describedby="describedBy"
              :title="title"
              @click="openCreateModal"
            >
              <CpIcon name="plus" :size="16" />
              <span>新建定时/到期策略</span>
            </button>
          </template>
        </DisabledActionHint>
      </template>
    </PageHeader>

    <AutomationSubnav />

    <ErrorBanner :error="localError" allow-retry :retrying="loading" @dismiss="localError = null" @retry="loadData" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="schedules-notice">
      {{ notice }}
    </div>

    <div class="cp-notice-box cp-notice-primary">
      <strong>调度与 DST 安全规则（JOB-02）：</strong>
      夏令时跳过不存在时间，重复当地时间每次排程仅执行一次；错过窗口默认在 10 分钟内合并补一次；
      <strong>到期销毁错过执行窗口时转待复核并重新预告，禁止直接补删</strong>。
    </div>

    <div class="cp-grid-3">
      <div class="cp-kpi-card">
        <div class="cp-kpi-label">排程总数</div>
        <div class="cp-kpi-value cp-num" data-testid="schedules-total-count">{{ schedules.length }}</div>
      </div>
      <div class="cp-kpi-card">
        <div class="cp-kpi-label">启用中</div>
        <div class="cp-kpi-value cp-num" data-testid="schedules-enabled-count">{{ enabledCount }}</div>
      </div>
      <div class="cp-kpi-card">
        <div class="cp-kpi-label">到期策略数</div>
        <div class="cp-kpi-value cp-num" data-testid="schedules-expiry-count">{{ expirationCount }}</div>
      </div>
    </div>

    <div class="cp-card">
      <div class="cp-filter-bar">
        <div class="cp-filter-item">
          <label for="sched-search">搜索名称 / 实例 / 时区</label>
          <input
            id="sched-search"
            v-model="searchText"
            type="search"
            class="cp-input"
            placeholder="搜索排程名或实例…"
            data-testid="schedules-search-input"
          />
        </div>
        <div class="cp-filter-item">
          <label for="sched-kind-filter">触发类型</label>
          <select id="sched-kind-filter" v-model="kindFilter" class="cp-select" data-testid="schedules-kind-filter">
            <option value="all">全部类型</option>
            <option v-for="(label, k) in SCHEDULE_KIND_LABELS" :key="k" :value="k">{{ label }}</option>
          </select>
        </div>
        <div class="cp-filter-item">
          <label for="sched-action-filter">执行动作</label>
          <select id="sched-action-filter" v-model="actionFilter" class="cp-select" data-testid="schedules-action-filter">
            <option value="all">全部动作</option>
            <option v-for="(label, a) in SCHEDULE_ACTION_LABELS" :key="a" :value="a">{{ label }}</option>
          </select>
        </div>
        <div class="cp-filter-item">
          <label for="sched-status-filter">状态</label>
          <select id="sched-status-filter" v-model="statusFilter" class="cp-select">
            <option value="all">全部</option>
            <option value="enabled">已启用</option>
            <option value="paused">已暂停</option>
          </select>
        </div>
        <div v-if="hasActiveFilters" style="display: flex; align-items: flex-end">
          <button type="button" class="cp-btn cp-btn-ghost" data-testid="clear-schedules-filters-btn" @click="clearFilters">
            清除筛选
          </button>
        </div>
      </div>
    </div>

    <div v-if="loading" class="cp-skeleton-card" aria-busy="true" aria-label="正在加载定时与到期策略">
      <div class="cp-skeleton-line" style="width: 42%" />
      <div class="cp-skeleton-row" />
      <div class="cp-skeleton-row" />
      <div class="cp-skeleton-row" />
    </div>

    <EmptyState
      v-else-if="filteredSchedules.length === 0"
      icon="calendar"
      :title="schedules.length === 0 ? '暂无定时或到期策略' : '暂无匹配的定时或到期策略'"
      :description="
        schedules.length === 0
          ? '创建定时开关机、自动快照、轮换 IP 或到期提醒/销毁策略后，将按 IANA 时区自动调度。'
          : '请调整搜索关键词、触发类型、执行动作或状态筛选条件。'
      "
      data-testid="schedules-empty"
    >
      <template #actions>
        <button v-if="hasActiveFilters" type="button" class="cp-btn" @click="clearFilters">清除筛选</button>
        <button
          v-else-if="canWrite"
          type="button"
          class="cp-btn cp-btn-primary"
          @click="openCreateModal"
        >
          <CpIcon name="plus" :size="16" />
          <span>新建定时/到期策略</span>
        </button>
      </template>
    </EmptyState>

    <template v-else>
      <div class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table" data-testid="schedules-table">
            <thead>
              <tr>
                <th>名称与版本</th>
                <th>类型与表达式</th>
                <th>动作</th>
                <th>目标实例</th>
                <th>未来 5 次执行预览（UTC / IANA 本地）</th>
                <th>最近执行结果</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in filteredSchedules" :key="item.id" :data-testid="`schedule-row-${item.id}`">
                <td>
                  <strong>{{ item.name }}</strong>
                  <div class="cp-field-help">ID: <code class="cp-mono">{{ item.id }}</code> · v{{ item.version }}</div>
                </td>
                <td>
                  <span class="cp-badge">{{ SCHEDULE_KIND_LABELS[item.kind] }}</span>
                  <div class="cp-field-help">
                    <code v-if="item.cron_expr" class="cp-mono">{{ item.cron_expr }}</code>
                    <span v-else-if="item.run_at">{{ formatInTimezone(item.run_at, item.timezone) }}</span>
                    <span v-else-if="item.duration_minutes">{{ item.duration_minutes }} 分钟</span>
                  </div>
                  <div class="cp-field-help">时区：{{ item.timezone }}</div>
                </td>
                <td>
                  <span
                    class="cp-badge"
                    :class="item.action === 'expire_destroy' ? 'cp-badge-danger' : 'cp-badge-primary'"
                  >
                    {{ SCHEDULE_ACTION_LABELS[item.action] }}
                  </span>
                </td>
                <td>{{ formatTargets(item.target_instance_ids) }}</td>
                <td>
                  <div v-if="item.next_runs_utc.length > 0">
                    <div class="cp-num">UTC: {{ formatUtcDateTime(item.next_runs_utc[0]) }}</div>
                    <div class="cp-field-help cp-num">
                      本地: {{ item.next_runs_local?.[0] || formatInTimezone(item.next_runs_utc[0], item.timezone) }}
                    </div>
                  </div>
                  <span v-else class="cp-field-help">无待执行计划</span>
                  <button
                    type="button"
                    class="cp-btn cp-btn-sm"
                    style="margin-top: 6px"
                    :data-testid="`preview-existing-${item.id}`"
                    @click="openInspectModal(item)"
                  >
                    <CpIcon name="clock" :size="14" />
                    <span>试算未来 5 次</span>
                  </button>
                </td>
                <td>
                  <span v-if="item.last_result">{{ item.last_result }}</span>
                  <span v-else class="cp-field-help">尚未执行</span>
                  <div style="margin-top: 4px">
                    <RouterLink
                      v-if="item.target_instance_ids[0]"
                      :to="`/automation/jobs?target_id=${encodeURIComponent(item.target_instance_ids[0])}`"
                      class="cp-field-help"
                      style="color: var(--cp-primary); font-weight: 600; text-decoration: none"
                    >
                      查看执行记录 ↗
                    </RouterLink>
                  </div>
                </td>
                <td>
                  <span
                    class="cp-badge"
                    :class="item.enabled ? 'cp-badge-success' : 'cp-badge-warning'"
                  >
                    <span class="cp-status-dot" :class="item.enabled ? 'cp-status-dot--success' : 'cp-status-dot--warning'" aria-hidden="true" />
                    {{ item.enabled ? '已启用' : '已暂停' }}
                  </span>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <DisabledActionHint
                      :id="`toggle-sched-${item.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :data-testid="`toggle-schedule-${item.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="toggleScheduleEnabled(item)"
                        >
                          <CpIcon :name="item.enabled ? 'pause' : 'play'" :size="14" />
                          <span>{{ item.enabled ? '暂停' : '恢复' }}</span>
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      :id="`run-sched-${item.id}`"
                      :disabled="!canWrite || !item.enabled"
                      :reason-code="!canWrite ? 'READONLY_OR_INSUFFICIENT_SCOPE' : undefined"
                      :reason="!canWrite ? undefined : '排程处于暂停状态，请先恢复后再立即执行'"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-primary"
                          :data-testid="`run-schedule-${item.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="handleRunNow(item)"
                        >
                          立即执行
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      v-if="canExtendSchedule(item)"
                      :id="`extend-sched-${item.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :data-testid="`extend-schedule-${item.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="openExtendModal(item)"
                        >
                          延长到期
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      :id="`edit-sched-${item.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :data-testid="`edit-schedule-${item.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="openEditModal(item)"
                        >
                          编辑
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      :id="`del-sched-${item.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-danger"
                          :data-testid="`delete-schedule-${item.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="openDeleteModal(item)"
                        >
                          删除
                        </button>
                      </template>
                    </DisabledActionHint>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="cp-mobile-cards" data-testid="schedules-mobile-cards">
        <article v-for="item in filteredSchedules" :key="item.id" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong>{{ item.name }}</strong>
            <span class="cp-badge" :class="item.enabled ? 'cp-badge-success' : 'cp-badge-warning'">
              {{ item.enabled ? '已启用' : '已暂停' }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">类型 / 动作</span>
            <span>{{ SCHEDULE_KIND_LABELS[item.kind] }} · {{ SCHEDULE_ACTION_LABELS[item.action] }}</span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">表达式 / 时区</span>
            <span>
              <code v-if="item.cron_expr" class="cp-mono">{{ item.cron_expr }}</code>
              <span v-else-if="item.run_at">{{ formatInTimezone(item.run_at, item.timezone) }}</span>
              <span v-else-if="item.duration_minutes">{{ item.duration_minutes }} 分钟</span>
              · {{ item.timezone }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">目标实例</span>
            <span>{{ formatTargets(item.target_instance_ids) }}</span>
          </div>
          <div v-if="item.next_runs_utc.length > 0" class="cp-mobile-card-row">
            <span class="cp-text-muted">下次执行</span>
            <span class="cp-num">{{ formatUtcDateTime(item.next_runs_utc[0]) }}</span>
          </div>
          <div class="cp-row-actions">
            <button type="button" class="cp-btn cp-btn-sm" @click="openInspectModal(item)">未来 5 次</button>
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="!canWrite"
              @click="toggleScheduleEnabled(item)"
            >
              {{ item.enabled ? '暂停' : '恢复' }}
            </button>
            <button
              type="button"
              class="cp-btn cp-btn-sm cp-btn-primary"
              :disabled="!canWrite || !item.enabled"
              @click="handleRunNow(item)"
            >
              立即执行
            </button>
            <button
              v-if="canExtendSchedule(item)"
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="!canWrite"
              @click="openExtendModal(item)"
            >
              延长到期
            </button>
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="!canWrite"
              @click="openEditModal(item)"
            >
              编辑
            </button>
            <button
              type="button"
              class="cp-btn cp-btn-sm cp-btn-danger"
              :disabled="!canWrite"
              @click="openDeleteModal(item)"
            >
              删除
            </button>
          </div>
        </article>
      </div>
    </template>

    <!-- Create / Edit Schedule Modal -->
    <AutomationModal
      :open="formOpen"
      :title="editingSchedule ? `编辑排程：${editingSchedule.name}` : '新建定时与到期策略'"
      @close="formOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="submitSchedule()">
        <div v-if="formError" class="cp-notice-box cp-notice-danger" role="alert" data-testid="schedule-form-error">
          {{ formError }}
        </div>

        <div class="cp-field-group">
          <label for="sched-form-name">排程名称</label>
          <input id="sched-form-name" v-model="form.name" type="text" class="cp-input" required data-testid="sched-name-input" />
        </div>

        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="sched-form-kind">触发类型</label>
            <select id="sched-form-kind" v-model="form.kind" class="cp-select" data-testid="sched-kind-select">
              <option v-for="(label, k) in SCHEDULE_KIND_LABELS" :key="k" :value="k">{{ label }}</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="sched-form-action">执行动作</label>
            <select id="sched-form-action" v-model="form.action" class="cp-select" data-testid="sched-action-select">
              <option v-for="(label, a) in SCHEDULE_ACTION_LABELS" :key="a" :value="a">{{ label }}</option>
            </select>
          </div>
        </div>

        <div v-if="form.action === 'expire_destroy'" class="cp-notice-box cp-notice-danger">
          <strong>高危动作提示：</strong>到期销毁（<code>expire_destroy</code>）提交前将强制核验 5 分钟重认证与单次 <code>X-Confirmation-Token</code>，执行前进入默认 30 分钟可取消倒计时。
        </div>

        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="sched-form-tz">IANA 时区</label>
            <input
              id="sched-form-tz"
              v-model="form.timezone"
              list="cp-iana-tz-list"
              class="cp-input"
              :aria-invalid="!timezoneValid"
              data-testid="sched-timezone-input"
            />
            <datalist id="cp-iana-tz-list">
              <option v-for="tz in COMMON_TIMEZONES" :key="tz" :value="tz" />
            </datalist>
            <p v-if="!timezoneValid" class="cp-field-error" data-testid="sched-timezone-error">
              请输入有效的 IANA 时区（如 Asia/Shanghai、UTC）
            </p>
          </div>

          <div v-if="needsCron" class="cp-field-group">
            <label for="sched-form-cron">五字段 Cron（分 时 日 月 周）</label>
            <input
              id="sched-form-cron"
              v-model="form.cron_expr"
              type="text"
              class="cp-input"
              placeholder="0 3 * * *"
              :aria-invalid="form.kind === 'cron' && !cronValidation.valid"
              data-testid="sched-cron-input"
            />
            <p v-if="form.kind === 'cron' && !cronValidation.valid" class="cp-field-error" data-testid="sched-cron-error">
              {{ cronValidation.error }}
            </p>
          </div>

          <div v-if="needsRunAt" class="cp-field-group">
            <label for="sched-form-runat">执行 / 到期时间</label>
            <input id="sched-form-runat" v-model="form.run_at_local" type="datetime-local" class="cp-input" data-testid="sched-runat-input" />
          </div>

          <div v-if="needsDuration" class="cp-field-group">
            <label for="sched-form-duration">运行时长（分钟）</label>
            <input id="sched-form-duration" v-model.number="form.duration_minutes" type="number" min="1" class="cp-input" />
          </div>
        </div>

        <div class="cp-field-group">
          <label>目标实例</label>
          <div v-if="instances.length > 0" class="cp-chip-list">
            <label v-for="inst in instances" :key="inst.id" class="cp-check-label" style="display: inline-flex; gap: 6px; align-items: center;">
              <input v-model="form.target_instance_ids" type="checkbox" :value="inst.id" />
              <span>{{ inst.alias }} ({{ inst.region }})</span>
            </label>
          </div>
          <input
            v-model="form.custom_target_ids"
            type="text"
            class="cp-input"
            placeholder="或输入逗号分隔的实例 ID，例如 inst_1, inst_2"
            data-testid="sched-targets-input"
          />
        </div>

        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="sched-form-remind">到期前提醒（分钟，逗号分隔）</label>
            <input id="sched-form-remind" v-model="form.remind_before_text" type="text" class="cp-input" placeholder="60,15" />
          </div>
          <div class="cp-field-group">
            <label class="cp-check-label" style="margin-top: 22px">
              <input v-model="form.enabled" type="checkbox" />
              <span>创建/保存后立即启用</span>
            </label>
          </div>
        </div>

        <div v-if="previewResult" class="cp-notice-box cp-notice-primary" data-testid="sched-preview-result">
          <strong>试算未来 5 次执行（{{ previewResult.timezone }}）：</strong>
          <ol class="cp-runs-list">
            <li v-for="(utc, idx) in previewResult.next_runs_utc" :key="utc">
              UTC: <code>{{ formatUtcDateTime(utc) }}</code> · 当地:
              <strong>{{ previewResult.next_runs_local[idx] || formatInTimezone(utc, previewResult.timezone) }}</strong>
            </li>
          </ol>
          <ul v-if="previewResult.dst_notes?.length" class="cp-runs-list">
            <li v-for="n in previewResult.dst_notes" :key="n">{{ n }}</li>
          </ul>
        </div>

        <div class="cp-row-actions" style="justify-content: flex-end">
          <button
            type="button"
            class="cp-btn"
            data-testid="sched-dryrun-btn"
            :disabled="previewBusy || !timezoneValid || (form.kind === 'cron' && !cronValidation.valid)"
            @click="runDryPreview"
          >
            {{ previewBusy ? '试算中…' : '试算未来 5 次执行' }}
          </button>
          <button type="button" class="cp-btn" @click="formOpen = false">取消</button>
          <button
            type="submit"
            class="cp-btn"
            :class="form.action === 'expire_destroy' ? 'cp-btn-danger' : 'cp-btn-primary'"
            data-testid="sched-submit-btn"
            :disabled="formBusy || !timezoneValid || (form.kind === 'cron' && !cronValidation.valid)"
          >
            {{ formBusy ? '保存中…' : editingSchedule ? '保存修改' : '确认创建' }}
          </button>
        </div>
      </form>
    </AutomationModal>

    <!-- Inspect / Next 5 runs modal -->
    <AutomationModal
      :open="Boolean(inspectSchedule)"
      :title="`未来 5 次执行试算：${inspectSchedule?.name || ''}`"
      @close="inspectSchedule = null"
    >
      <div v-if="inspectBusy" aria-busy="true">正在试算未来执行时刻…</div>
      <div v-else-if="inspectPreview" data-testid="inspect-preview-panel">
        <p class="cp-field-help">时区：{{ inspectPreview.timezone }}</p>
        <ol class="cp-runs-list">
          <li v-for="(utc, idx) in inspectPreview.next_runs_utc" :key="utc">
            UTC: <code>{{ formatUtcDateTime(utc) }}</code> · 当地:
            <strong>{{ inspectPreview.next_runs_local[idx] || formatInTimezone(utc, inspectPreview.timezone) }}</strong>
          </li>
        </ol>
        <div v-if="inspectPreview.dst_notes?.length" class="cp-notice-box cp-notice-warning" style="margin-top: 10px">
          <strong>夏令时 (DST) 提示：</strong>
          <ul class="cp-runs-list">
            <li v-for="n in inspectPreview.dst_notes" :key="n">{{ n }}</li>
          </ul>
        </div>
      </div>
    </AutomationModal>

    <!-- Extend Expiration modal -->
    <AutomationModal
      :open="extendOpen"
      :title="`延长到期时间：${extendingSchedule?.name || ''}`"
      @close="extendOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="handleExtendSubmit">
        <div class="cp-field-group">
          <label for="extend-minutes">延长时间（分钟，5 ~ 10080）</label>
          <input
            id="extend-minutes"
            v-model.number="extendForm.extend_minutes"
            type="number"
            min="5"
            max="10080"
            class="cp-input"
            required
            data-testid="extend-minutes-input"
          />
        </div>
        <div class="cp-field-group">
          <label for="extend-reason">延期原因（可选）</label>
          <input id="extend-reason" v-model="extendForm.reason" type="text" class="cp-input" />
        </div>
        <p class="cp-field-help">提交后将校验版本 v{{ extendingSchedule?.version }} 并自动作废已排队的旧到期销毁任务。</p>
        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="extendOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" data-testid="extend-submit-btn" :disabled="extendBusy">
            {{ extendBusy ? '提交中…' : '确认延期' }}
          </button>
        </div>
      </form>
    </AutomationModal>

    <!-- High-risk confirmation for expire_destroy -->
    <ConfirmDangerModal
      :open="expireDestroyConfirmOpen"
      mode="high_risk"
      title="确认启用到期自动销毁策略（不可逆高危操作）"
      :resource-name="pendingSchedulePayload?.name || ''"
      :billing-notice="`将对 ${pendingSchedulePayload?.target_instance_ids.length ?? 0} 台实例启用自动到期销毁，需先完成 5 分钟安全重认证并签发单次确认凭证。`"
      :impact-summary="'到期触发并经过 30 分钟倒计时后将不可逆销毁云端实例（默认不跳过保护锁校验）。'"
      require-confirm-text
      expected-confirm-text="确认启用自动销毁"
      requires-reauth
      :loading="expireDestroyBusy"
      @close="expireDestroyConfirmOpen = false; pendingSchedulePayload = null"
      @request-reauth="auth.openReauthModal('启用到期自动销毁')"
      @confirm="confirmExpireDestroySchedule"
    />

    <!-- Delete confirmation -->
    <ConfirmDangerModal
      :open="deleteModalOpen"
      mode="high_risk"
      title="确认删除定时/到期策略"
      :resource-name="deletingSchedule?.name || ''"
      :impact-summary="'删除策略将同时取消尚未执行的排队触发任务，不影响已完成的云端历史记录。'"
      :requires-reauth="false"
      :loading="deleteBusy"
      @close="deleteModalOpen = false"
      @confirm="handleConfirmDelete"
    />
  </section>
</template>
