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
  isValidIanaTimezone,
  validateFiveFieldCron,
} from '../helpers'

const auth = useAuthStore()

const loading = ref(true)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const policies = ref<ApiSchemas['SnapshotPolicy'][]>([])
const instances = ref<ApiSchemas['InstanceSummary'][]>([])
const searchText = ref('')
const statusFilter = ref<'all' | 'enabled' | 'paused'>('all')

const isReadonly = computed(() => auth.isReadonly.value)
const isAdmin = computed(() => auth.isSuperAdmin.value)
const canWrite = computed(() => !isReadonly.value && Boolean(auth.state.user))

const formOpen = ref(false)
const formBusy = ref(false)
const formError = ref('')
const editingPolicy = ref<ApiSchemas['SnapshotPolicy'] | null>(null)

const form = reactive({
  instance_id: '',
  schedule_preset: 'cron' as 'hourly' | 'daily' | 'weekly' | 'cron',
  cron_expr: '0 2 * * *',
  timezone: 'Asia/Shanghai',
  retain_count: 7,
  retain_days: 30,
  enabled: true,
})

const deleteModalOpen = ref(false)
const deleteBusy = ref(false)
const deletingPolicy = ref<ApiSchemas['SnapshotPolicy'] | null>(null)
const deleteRequiresConfirmToken = ref(false)

const instanceById = computed(() => {
  const map = new Map<string, ApiSchemas['InstanceSummary']>()
  for (const inst of instances.value) {
    map.set(inst.id, inst)
  }
  return map
})

const filteredPolicies = computed(() => {
  const q = searchText.value.trim().toLowerCase()
  return policies.value.filter((p) => {
    if (statusFilter.value === 'enabled' && !p.enabled) return false
    if (statusFilter.value === 'paused' && p.enabled) return false
    if (q) {
      const inst = instanceById.value.get(p.instance_id)
      const hay = `${p.id} ${p.instance_id} ${inst?.alias ?? ''} ${p.cron_expr} ${p.timezone}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
})

const cronValidation = computed(() => validateFiveFieldCron(form.cron_expr))
const timezoneValid = computed(() => isValidIanaTimezone(form.timezone))

function applyPreset(preset: 'hourly' | 'daily' | 'weekly' | 'cron') {
  form.schedule_preset = preset
  if (preset === 'hourly') form.cron_expr = '0 * * * *'
  else if (preset === 'daily') form.cron_expr = '0 2 * * *'
  else if (preset === 'weekly') form.cron_expr = '0 3 * * 0'
}

async function loadData() {
  loading.value = true
  localError.value = null
  try {
    const [polRes, instRes] = await Promise.all([
      automationApi.listSnapshotPolicies({ limit: 100 }),
      automationApi.listInstances({ limit: 100 }).catch(() => ({
        items: [] as ApiSchemas['InstanceSummary'][],
      })),
    ])
    policies.value = polRes.items
    instances.value = instRes.items
    updatedAt.value = new Date().toISOString()
    auth.markDataFresh(updatedAt.value)
  } catch (err) {
    localError.value =
      err instanceof ApiError
        ? err
        : new ApiError({
            status: 500,
            code: 'LOAD_SNAPSHOT_POLICIES_FAILED',
            message: '加载定时快照策略失败',
            requestId: '',
            retryable: true,
          })
  } finally {
    loading.value = false
  }
}

function openCreateModal() {
  editingPolicy.value = null
  formError.value = ''
  form.instance_id = instances.value[0]?.id || ''
  form.schedule_preset = 'daily'
  form.cron_expr = '0 2 * * *'
  form.timezone = auth.state.user?.timezone || 'Asia/Shanghai'
  form.retain_count = 7
  form.retain_days = 30
  form.enabled = true
  formOpen.value = true
}

function openEditModal(item: ApiSchemas['SnapshotPolicy']) {
  editingPolicy.value = item
  formError.value = ''
  form.instance_id = item.instance_id
  form.schedule_preset = 'cron'
  form.cron_expr = item.cron_expr
  form.timezone = item.timezone
  form.retain_count = item.retain_count
  form.retain_days = item.retain_days
  form.enabled = item.enabled
  formOpen.value = true
}

async function submitPolicy() {
  formError.value = ''
  if (!form.instance_id.trim()) {
    formError.value = '请选择或输入目标实例 ID'
    return
  }
  if (!timezoneValid.value) {
    formError.value = `无效的 IANA 时区：${form.timezone}`
    return
  }
  if (!cronValidation.value.valid) {
    formError.value = cronValidation.value.error || 'Cron 表达式无效'
    return
  }
  if (form.retain_count < 1 || form.retain_days < 1) {
    formError.value = '保留数量（retain_count）与保留天数（retain_days）必须至少为 1'
    return
  }

  const body: ApiSchemas['CreateSnapshotPolicyRequest'] = {
    instance_id: form.instance_id.trim(),
    cron_expr: form.cron_expr.trim(),
    timezone: form.timezone.trim(),
    retain_count: Math.trunc(form.retain_count),
    retain_days: Math.trunc(form.retain_days),
    enabled: form.enabled,
  }

  formBusy.value = true
  localError.value = null
  try {
    if (editingPolicy.value) {
      await automationApi.updateSnapshotPolicy(editingPolicy.value.id, body)
      notice.value = `已更新实例 ${body.instance_id} 的快照保留策略`
    } else {
      await automationApi.createSnapshotPolicy(body)
      notice.value = `已创建实例 ${body.instance_id} 的自动快照策略`
    }
    formOpen.value = false
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  } finally {
    formBusy.value = false
  }
}

async function toggleEnabled(item: ApiSchemas['SnapshotPolicy']) {
  if (!canWrite.value) return
  localError.value = null
  try {
    await automationApi.updateSnapshotPolicy(item.id, {
      instance_id: item.instance_id,
      cron_expr: item.cron_expr,
      timezone: item.timezone,
      retain_count: item.retain_count,
      retain_days: item.retain_days,
      enabled: !item.enabled,
    })
    notice.value = !item.enabled ? `已恢复快照策略 ${item.id}` : `已暂停快照策略 ${item.id}`
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

async function runPolicyNow(item: ApiSchemas['SnapshotPolicy']) {
  if (!canWrite.value || !item.enabled) return
  localError.value = null
  try {
    const snapName = `auto-${item.instance_id}-${Date.now()}`
    const accepted = await automationApi.runSnapshotNow({
      instance_id: item.instance_id,
      name: snapName,
    })
    notice.value = `已立即触发快照任务（${accepted.job_id || accepted.status_url}）`
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

function openDeleteModal(item: ApiSchemas['SnapshotPolicy']) {
  deletingPolicy.value = item
  deleteRequiresConfirmToken.value = false
  deleteModalOpen.value = true
}

async function confirmDeletePolicy() {
  if (!deletingPolicy.value) return
  const target = deletingPolicy.value
  deleteBusy.value = true
  localError.value = null
  try {
    let token: string | undefined
    if (deleteRequiresConfirmToken.value) {
      const issued = await acquireConfirmationToken({
        action: 'snapshot_policy.delete',
        actionLabel: `删除自动快照策略 ${target.id}`,
        resources: [
          {
            resource_type: 'instance',
            resource_id: target.instance_id,
            generation: instanceById.value.get(target.instance_id)?.generation ?? 1,
          },
        ],
        params: { policy_id: target.id },
      })
      if (!issued) {
        deleteBusy.value = false
        return
      }
      token = issued
    }
    await automationApi.deleteSnapshotPolicy(target.id, token)
    notice.value = `已删除自动快照策略 ${target.id}`
    deleteModalOpen.value = false
    deletingPolicy.value = null
    await loadData()
  } catch (err) {
    if (
      err instanceof ApiError &&
      (err.code === 'REAUTH_REQUIRED' || err.code === 'CONFIRMATION_REQUIRED')
    ) {
      deleteRequiresConfirmToken.value = true
      localError.value = err
    } else {
      localError.value = err instanceof ApiError ? err : null
    }
  } finally {
    deleteBusy.value = false
  }
}

function formatInstanceLabel(instanceId: string): string {
  const inst = instanceById.value.get(instanceId)
  return inst ? `${inst.alias} (${inst.region})` : instanceId
}

const hasActiveFilters = computed(() => searchText.value.trim() !== '' || statusFilter.value !== 'all')

function clearFilters() {
  searchText.value = ''
  statusFilter.value = 'all'
}

onMounted(() => {
  void loadData()
})
</script>

<template>
  <section class="cp-page cp-auto-page" data-testid="snapshot-policies-view">
    <PageHeader
      title="自动快照策略"
      :count="policies.length"
      count-label="自动快照策略总数"
      :subtitle="`配置实例级定时快照 Cron、最大保留份数（retain_count）与保留天数（retain_days）。${isAdmin ? '（管理员可见全量策略）' : '（仅管理本人名下实例策略）'}`"
    >
      <template #actions>
        <RouterLink to="/snapshots" class="cp-btn" data-testid="goto-snapshots-link">
          <CpIcon name="snapshot" :size="16" />
          <span>快照与恢复</span>
          <CpIcon name="arrow-up-right" :size="14" />
        </RouterLink>
        <button
          type="button"
          class="cp-btn"
          data-testid="refresh-snapshot-policies-btn"
          :disabled="loading"
          :aria-busy="loading"
          @click="loadData"
        >
          <CpIcon name="refresh" :size="16" />
          <span>刷新</span>
        </button>
        <DisabledActionHint
          id="create-snapshot-policy-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, title, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-primary"
              data-testid="open-create-snapshot-policy-btn"
              :disabled="disabled"
              :aria-describedby="describedBy"
              :title="title"
              @click="openCreateModal"
            >
              <CpIcon name="plus" :size="16" />
              <span>新建快照策略</span>
            </button>
          </template>
        </DisabledActionHint>
      </template>
    </PageHeader>

    <AutomationSubnav />

    <ErrorBanner :error="localError" allow-retry :retrying="loading" @dismiss="localError = null" @retry="loadData" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="snapshot-policies-notice">
      {{ notice }}
    </div>

    <div class="cp-notice-box cp-notice-warning">
      <strong>保留与计费提示（VM-04）：</strong>
      超出 <code>retain_count</code> 数量上限或超过 <code>retain_days</code> 天数的自动快照将按独立清理策略自动回收；快照按云端实际占用容量持续计费，删除策略不会删除既有云端快照。
      如需手动快照或恢复到新实例，请前往
      <RouterLink to="/snapshots" style="color: var(--cp-primary); font-weight: 600">快照管理</RouterLink>。
    </div>

    <div class="cp-card">
      <div class="cp-filter-bar">
        <div class="cp-filter-item">
          <label for="snap-pol-search">搜索实例 / 策略 ID / 时区</label>
          <input
            id="snap-pol-search"
            v-model="searchText"
            type="search"
            class="cp-input"
            placeholder="搜索实例或策略…"
            data-testid="snapshot-policies-search"
          />
        </div>
        <div class="cp-filter-item">
          <label for="snap-pol-status">状态</label>
          <select id="snap-pol-status" v-model="statusFilter" class="cp-select">
            <option value="all">全部</option>
            <option value="enabled">已启用</option>
            <option value="paused">已暂停</option>
          </select>
        </div>
        <div v-if="hasActiveFilters" style="display: flex; align-items: flex-end">
          <button type="button" class="cp-btn cp-btn-ghost" @click="clearFilters">清除筛选</button>
        </div>
      </div>
    </div>

    <div v-if="loading" class="cp-skeleton-card" aria-busy="true" aria-label="正在加载自动快照策略">
      <div class="cp-skeleton-line" style="width: 45%" />
      <div class="cp-skeleton-row" />
      <div class="cp-skeleton-row" />
    </div>

    <EmptyState
      v-else-if="filteredPolicies.length === 0"
      icon="snapshot"
      :title="policies.length === 0 ? '暂无自动快照策略' : '暂无匹配的自动快照策略'"
      :description="
        policies.length === 0
          ? '为实例配置定时快照 Cron、最大保留份数与保留天数后，将自动按周期创建并清理过期快照。'
          : '请调整搜索关键词或状态筛选条件。'
      "
      data-testid="snapshot-policies-empty"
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
          <span>新建快照策略</span>
        </button>
      </template>
    </EmptyState>

    <template v-else>
      <div class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table" data-testid="snapshot-policies-table">
            <thead>
              <tr>
                <th>策略 ID</th>
                <th>目标实例</th>
                <th>Cron 与 IANA 时区</th>
                <th>清理与保留策略</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in filteredPolicies" :key="item.id" :data-testid="`snapshot-policy-row-${item.id}`">
                <td><code class="cp-mono">{{ item.id }}</code></td>
                <td>{{ formatInstanceLabel(item.instance_id) }}</td>
                <td>
                  <code class="cp-mono">{{ item.cron_expr }}</code>
                  <div class="cp-field-help">时区：{{ item.timezone }}</div>
                </td>
                <td>
                  <div>保留最近 <strong class="cp-num">{{ item.retain_count }}</strong> 份</div>
                  <div class="cp-field-help">最长保留 <span class="cp-num">{{ item.retain_days }}</span> 天后自动清理</div>
                </td>
                <td>
                  <span class="cp-badge" :class="item.enabled ? 'cp-badge-success' : 'cp-badge-warning'">
                    <span class="cp-status-dot" :class="item.enabled ? 'cp-status-dot--success' : 'cp-status-dot--warning'" aria-hidden="true" />
                    {{ item.enabled ? '已启用' : '已暂停' }}
                  </span>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <DisabledActionHint
                      :id="`run-snap-${item.id}`"
                      :disabled="!canWrite || !item.enabled"
                      :reason-code="!canWrite ? 'READONLY_OR_INSUFFICIENT_SCOPE' : undefined"
                      :reason="!canWrite ? undefined : '策略已暂停，请先恢复启用后再立即执行'"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-primary"
                          :data-testid="`run-snapshot-policy-${item.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="runPolicyNow(item)"
                        >
                          立即快照
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      :id="`toggle-snap-${item.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :data-testid="`toggle-snapshot-policy-${item.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="toggleEnabled(item)"
                        >
                          {{ item.enabled ? '暂停' : '恢复' }}
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      :id="`edit-snap-${item.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :data-testid="`edit-snapshot-policy-${item.id}`"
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
                      :id="`del-snap-${item.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-danger"
                          :data-testid="`delete-snapshot-policy-${item.id}`"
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

      <div class="cp-mobile-cards" data-testid="snapshot-policies-mobile-cards">
        <article v-for="item in filteredPolicies" :key="item.id" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong>{{ formatInstanceLabel(item.instance_id) }}</strong>
            <span class="cp-badge" :class="item.enabled ? 'cp-badge-success' : 'cp-badge-warning'">
              {{ item.enabled ? '已启用' : '已暂停' }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">Cron / 时区</span>
            <span><code class="cp-mono">{{ item.cron_expr }}</code> · {{ item.timezone }}</span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">保留规则</span>
            <span class="cp-num">{{ item.retain_count }} 份 / {{ item.retain_days }} 天</span>
          </div>
          <div class="cp-row-actions">
            <button type="button" class="cp-btn cp-btn-sm cp-btn-primary" :disabled="!canWrite || !item.enabled" @click="runPolicyNow(item)">
              立即快照
            </button>
            <button type="button" class="cp-btn cp-btn-sm" :disabled="!canWrite" @click="toggleEnabled(item)">
              {{ item.enabled ? '暂停' : '恢复' }}
            </button>
            <button type="button" class="cp-btn cp-btn-sm" :disabled="!canWrite" @click="openEditModal(item)">
              编辑
            </button>
            <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="!canWrite" @click="openDeleteModal(item)">
              删除
            </button>
          </div>
        </article>
      </div>
    </template>

    <!-- Create / Edit Snapshot Policy Modal -->
    <AutomationModal
      :open="formOpen"
      :title="editingPolicy ? `编辑自动快照策略：${editingPolicy.id}` : '新建自动快照策略'"
      @close="formOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="submitPolicy">
        <div v-if="formError" class="cp-notice-box cp-notice-danger" role="alert" data-testid="snapshot-policy-form-error">
          {{ formError }}
        </div>

        <div class="cp-field-group">
          <label for="sp-instance">目标实例</label>
          <select
            v-if="instances.length > 0"
            id="sp-instance"
            v-model="form.instance_id"
            class="cp-select"
            data-testid="sp-instance-select"
          >
            <option v-for="inst in instances" :key="inst.id" :value="inst.id">
              {{ inst.alias }} ({{ inst.region }} · {{ inst.id }})
            </option>
          </select>
          <input
            v-model="form.instance_id"
            type="text"
            class="cp-input"
            placeholder="实例 ID，例如 inst_1"
            data-testid="sp-instance-input"
          />
        </div>

        <div class="cp-field-group">
          <label>调度周期预设</label>
          <div class="cp-row-actions">
            <button type="button" class="cp-btn cp-btn-sm" @click="applyPreset('hourly')">每小时</button>
            <button type="button" class="cp-btn cp-btn-sm" @click="applyPreset('daily')">每日 02:00</button>
            <button type="button" class="cp-btn cp-btn-sm" @click="applyPreset('weekly')">每周日 03:00</button>
          </div>
        </div>

        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="sp-cron">五字段 Cron</label>
            <input
              id="sp-cron"
              v-model="form.cron_expr"
              type="text"
              class="cp-input"
              :aria-invalid="!cronValidation.valid"
              data-testid="sp-cron-input"
            />
            <p v-if="!cronValidation.valid" class="cp-field-error" data-testid="sp-cron-error">
              {{ cronValidation.error }}
            </p>
          </div>

          <div class="cp-field-group">
            <label for="sp-tz">IANA 时区</label>
            <input
              id="sp-tz"
              v-model="form.timezone"
              list="cp-sp-tz-list"
              class="cp-input"
              :aria-invalid="!timezoneValid"
              data-testid="sp-timezone-input"
            />
            <datalist id="cp-sp-tz-list">
              <option v-for="tz in COMMON_TIMEZONES" :key="tz" :value="tz" />
            </datalist>
            <p v-if="!timezoneValid" class="cp-field-error" data-testid="sp-timezone-error">
              请输入有效的 IANA 时区
            </p>
          </div>
        </div>

        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="sp-retain-count">保留份数 (retain_count)</label>
            <input
              id="sp-retain-count"
              v-model.number="form.retain_count"
              type="number"
              min="1"
              class="cp-input"
              data-testid="sp-retain-count-input"
            />
          </div>
          <div class="cp-field-group">
            <label for="sp-retain-days">保留天数 (retain_days)</label>
            <input
              id="sp-retain-days"
              v-model.number="form.retain_days"
              type="number"
              min="1"
              class="cp-input"
              data-testid="sp-retain-days-input"
            />
          </div>
        </div>

        <label class="cp-check-label">
          <input v-model="form.enabled" type="checkbox" />
          <span>保存后立即启用定时快照与自动清理</span>
        </label>

        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="formOpen = false">取消</button>
          <button
            type="submit"
            class="cp-btn cp-btn-primary"
            data-testid="sp-submit-btn"
            :disabled="formBusy || !cronValidation.valid || !timezoneValid"
          >
            {{ formBusy ? '保存中…' : editingPolicy ? '保存修改' : '确认创建' }}
          </button>
        </div>
      </form>
    </AutomationModal>

    <ConfirmDangerModal
      :open="deleteModalOpen"
      mode="high_risk"
      title="确认删除自动快照策略"
      :resource-name="deletingPolicy ? `${deletingPolicy.id} (${deletingPolicy.instance_id})` : ''"
      :billing-notice="'删除策略将停止后续自动快照与基于该策略的自动清理，已创建的云端快照将继续按容量计费。'"
      :impact-summary="'请确认不再需要该定时快照调度。'"
      :requires-reauth="deleteRequiresConfirmToken"
      :loading="deleteBusy"
      @close="deleteModalOpen = false"
      @request-reauth="auth.openReauthModal('删除自动快照策略')"
      @confirm="confirmDeletePolicy"
    />
  </section>
</template>
