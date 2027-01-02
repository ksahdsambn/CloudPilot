<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { isReauthenticated, useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import { acquireConfirmationToken, consoleApi, ensureRecentReauth } from '../api'
import ConsoleSubnav, { type ConsoleSubnavTab } from '../components/ConsoleSubnav.vue'
import '../console.css'
import {
  canResumeReconciledMutations,
  copyToClipboard,
  formatBytes,
  formatDateTime,
  getReconciliationResumeBlockReason,
} from '../helpers'

const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const userTimezone = computed(() => auth.state.user?.timezone || 'Asia/Shanghai')

const settingsTabs: readonly ConsoleSubnavTab[] = [
  { label: '个人资料与偏好', to: '/settings' },
  { label: '我的配额', to: '/settings/quotas' },
  { label: '多因素与会话', to: '/settings/security' },
  { label: 'API 令牌', to: '/settings/tokens' },
  { label: '加密备份与恢复', to: '/settings/backups' },
  { label: '系统信息与健康', to: '/settings/system' },
]

const loading = ref(false)
const creatingBackup = ref(false)
const verifyingId = ref<string | null>(null)
const savingSchedule = ref(false)
const togglingMaintenance = ref(false)
const restoring = ref(false)
const runningReconcile = ref(false)
const resumingMutations = ref(false)

const localError = ref<ApiError | null>(null)
const notice = ref('')

const backups = ref<ApiSchemas['BackupItem'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta'] | null>(null)
const cursorStack = ref<string[]>([])
const currentCursor = ref<string | undefined>(undefined)

const schedule = ref<ApiSchemas['BackupScheduleConfig']>({
  enabled: true,
  cron_expr: '0 2 * * *',
  retain_count: 7,
  external_storage_uri: null,
})

const maintenance = ref<ApiSchemas['MaintenanceStatus'] | null>(null)
const maintenanceReasonInput = ref('')
const reconciliation = ref<ApiSchemas['ReconciliationState'] | null>(null)

// Restore modal state
const restoreTarget = ref<ApiSchemas['BackupItem'] | null>(null)
const restoreEnableMaint = ref(true)
const restoreConfirmRevoke = ref(true)
const restoreFreezeGrants = ref(true)
const restoreConfirmText = ref('')
const restoreDialogRef = ref<HTMLElement | null>(null)
const restoreCancelBtnRef = ref<HTMLButtonElement | null>(null)
const restorePreviousFocus = ref<HTMLElement | null>(null)

const canResumeMutations = computed(() => canResumeReconciledMutations(reconciliation.value))
const resumeBlockedReason = computed(() => getReconciliationResumeBlockReason(reconciliation.value))

async function loadAll(cursor?: string) {
  if (!isSuperAdmin.value) return
  loading.value = true
  localError.value = null
  try {
    const [listRes, schedRes, maintRes, reconRes] = await Promise.all([
      consoleApi.listBackups({ limit: 50, cursor, sort_by: 'created_at', sort_dir: 'desc' }),
      consoleApi.getBackupSchedule(),
      consoleApi.getMaintenanceStatus(),
      consoleApi.getReconciliationState(),
    ])
    backups.value = listRes.items
    pagination.value = listRes.pagination
    currentCursor.value = cursor
    schedule.value = schedRes
    maintenance.value = maintRes
    maintenanceReasonInput.value = maintRes.reason ?? ''
    reconciliation.value = reconRes
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function handleCreateBackup() {
  if (!isSuperAdmin.value) return
  creatingBackup.value = true
  localError.value = null
  try {
    const res = await consoleApi.createBackup()
    notice.value = res.message || `已提交加密备份任务 (${res.job_id ?? res.status})。`
    auth.announceStatus(notice.value, 'polite')
    await loadAll(currentCursor.value)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    creatingBackup.value = false
  }
}

async function handleVerifyBackup(item: ApiSchemas['BackupItem']) {
  if (!isSuperAdmin.value) return
  verifyingId.value = item.id
  localError.value = null
  try {
    const res = await consoleApi.verifyBackup(item.id)
    notice.value = res.message || `已触发备份 ${item.id} 完整性与解密校验 (${res.job_id ?? res.status})。`
    auth.announceStatus(notice.value, 'polite')
    await loadAll(currentCursor.value)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    verifyingId.value = null
  }
}

async function handleSaveSchedule() {
  if (!isSuperAdmin.value) return
  const ok = await ensureRecentReauth('更新定时加密备份策略')
  if (!ok) return
  savingSchedule.value = true
  localError.value = null
  try {
    schedule.value = await consoleApi.updateBackupSchedule({
      enabled: schedule.value.enabled,
      cron_expr: schedule.value.cron_expr.trim() || '0 2 * * *',
      retain_count: Math.max(7, Number(schedule.value.retain_count) || 7),
      external_storage_uri: schedule.value.external_storage_uri?.trim() || null,
    })
    notice.value = '定时备份配置已保存。'
    auth.announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    savingSchedule.value = false
  }
}

async function handleToggleMaintenance(nextEnabled: boolean) {
  if (!isSuperAdmin.value) return
  const params = {
    enabled: nextEnabled,
    reason: maintenanceReasonInput.value.trim() || null,
  }
  togglingMaintenance.value = true
  localError.value = null
  try {
    const token = await acquireConfirmationToken({
      action: 'system.maintenance.set',
      actionLabel: nextEnabled ? '开启系统维护模式' : '关闭系统维护模式',
      resources: [],
      params,
    })
    if (!token) return
    maintenance.value = await consoleApi.setMaintenanceMode(params, token)
    notice.value = maintenance.value.enabled ? '系统维护模式已开启。' : '系统维护模式已关闭。'
    auth.announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    togglingMaintenance.value = false
  }
}

function openRestoreModal(item: ApiSchemas['BackupItem']) {
  restoreTarget.value = item
  restoreEnableMaint.value = true
  restoreConfirmRevoke.value = true
  restoreFreezeGrants.value = true
  restoreConfirmText.value = ''
}

function closeRestoreModal() {
  restoreTarget.value = null
}

function getRestoreModalFocusables(): HTMLElement[] {
  if (!restoreDialogRef.value) return []
  const selector = [
    'button:not(:disabled)',
    'a[href]',
    'input:not(:disabled)',
    'select:not(:disabled)',
    'textarea:not(:disabled)',
    '[tabindex]:not([tabindex="-1"])',
  ].join(', ')
  return Array.from(restoreDialogRef.value.querySelectorAll<HTMLElement>(selector))
}

function handleRestoreModalKeydown(event: KeyboardEvent) {
  if (!restoreTarget.value) return
  if (event.key === 'Escape') {
    event.preventDefault()
    closeRestoreModal()
    return
  }
  if (event.key === 'Tab') {
    const focusables = getRestoreModalFocusables()
    if (focusables.length === 0) return
    const first = focusables[0]
    const last = focusables[focusables.length - 1]
    if (!first || !last) return
    const active = document.activeElement as HTMLElement | null
    if (event.shiftKey) {
      if (active === first || !restoreDialogRef.value?.contains(active)) {
        event.preventDefault()
        last.focus()
      }
    } else if (active === last || !restoreDialogRef.value?.contains(active)) {
      event.preventDefault()
      first.focus()
    }
  }
}

watch(restoreTarget, async (target, prevTarget) => {
  if (target && !prevTarget) {
    restorePreviousFocus.value =
      typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null
    if (typeof window !== 'undefined') {
      window.addEventListener('keydown', handleRestoreModalKeydown)
    }
    await nextTick()
    if (restoreCancelBtnRef.value) {
      restoreCancelBtnRef.value.focus()
    } else {
      getRestoreModalFocusables()[0]?.focus()
    }
  } else if (!target && prevTarget) {
    if (typeof window !== 'undefined') {
      window.removeEventListener('keydown', handleRestoreModalKeydown)
    }
    restorePreviousFocus.value?.focus?.()
    restorePreviousFocus.value = null
  }
})

const canSubmitRestore = computed(
  () =>
    Boolean(restoreTarget.value) &&
    Boolean(maintenance.value?.enabled) &&
    restoreEnableMaint.value &&
    restoreConfirmRevoke.value &&
    restoreConfirmText.value.trim() === 'RESTORE',
)

async function submitRestore() {
  if (!restoreTarget.value || !canSubmitRestore.value) return
  const target = restoreTarget.value
  const params = {
    enable_maintenance_mode: true as const,
    confirm_session_revocation: true as const,
    freeze_uncertain_grants: restoreFreezeGrants.value,
  }
  restoring.value = true
  localError.value = null
  try {
    const token = await acquireConfirmationToken({
      action: 'system.backup.restore',
      actionLabel: `隔离恢复加密备份 (${target.id})`,
      resources: [{ resource_type: 'backup', resource_id: target.id, generation: 1 }],
      params,
    })
    if (!token) return
    const res = await consoleApi.restoreBackup(target.id, params, token)
    restoreTarget.value = null
    notice.value =
      res.message ||
      `已受理备份 ${target.id} 隔离恢复任务 (${res.job_id ?? res.status})；恢复期间将强制吊销现有会话并锁定变更。`
    auth.announceStatus(notice.value, 'assertive')
    await loadAll(currentCursor.value)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    restoring.value = false
  }
}

async function handleRunReconciliation() {
  if (!isSuperAdmin.value) return
  const params = {
    account_ids: null,
    include_dns: true,
    include_jobs: true,
    reason: 'Post-restore read-only reconciliation',
  }
  runningReconcile.value = true
  localError.value = null
  try {
    const token = await acquireConfirmationToken({
      action: 'system.reconciliation.run',
      actionLabel: '触发恢复后只读对账扫描',
      resources: [],
      params,
    })
    if (!token) return
    const res = await consoleApi.runReconciliation(params, token)
    notice.value = res.message || `已启动只读对账扫描 (${res.job_id ?? res.status})。`
    auth.announceStatus(notice.value, 'polite')
    await loadAll(currentCursor.value)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    runningReconcile.value = false
  }
}

async function handleResumeMutations() {
  if (!isSuperAdmin.value) return
  const params = {
    confirm_reconciliation_reviewed: true,
    note: 'Admin reviewed reconciliation and resumed mutations',
  }
  resumingMutations.value = true
  localError.value = null
  try {
    const token = await acquireConfirmationToken({
      action: 'system.reconciliation.resume',
      actionLabel: '解除恢复后写冻结',
      resources: [],
      params,
    })
    if (!token) return
    reconciliation.value = await consoleApi.resumeReconciledMutations(params, token)
    notice.value = '已解除写冻结，系统恢复正常变更调度。'
    auth.announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    resumingMutations.value = false
  }
}

function nextPage() {
  if (!pagination.value?.next_cursor) return
  cursorStack.value.push(currentCursor.value ?? '')
  void loadAll(pagination.value.next_cursor)
}

function prevPage() {
  if (cursorStack.value.length === 0) return
  const prev = cursorStack.value.pop()
  void loadAll(prev || undefined)
}

watch(isSuperAdmin, (admin) => {
  if (!admin) {
    backups.value = []
    pagination.value = null
    maintenance.value = null
    reconciliation.value = null
    restoreTarget.value = null
    return
  }
  void loadAll()
})

onMounted(() => {
  if (isSuperAdmin.value) void loadAll()
})

onBeforeUnmount(() => {
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', handleRestoreModalKeydown)
  }
})
</script>

<template>
  <section class="cp-page" data-testid="backups-page">
    <div v-if="!isSuperAdmin" class="cp-card cp-notice-box cp-notice-danger" data-testid="admin-only-guard">
      <h1 style="margin: 0 0 6px; font-size: 18px">权限受限（仅超级管理员可访问）</h1>
      <p style="margin: 0 0 10px">加密备份、完整性校验、隔离恢复与对账放行属于超级管理员高危运维操作。</p>
      <RouterLink class="cp-btn cp-btn-sm" to="/settings">返回个人资料与偏好</RouterLink>
    </div>

    <template v-else>
      <PageHeader
        title="加密备份、校验与隔离恢复"
        :count="backups.length"
        subtitle="支持立即加密备份、定时策略（保留不少于 7 份）、完整性解密校验、维护模式门禁及恢复后只读对账"
      >
        <template #badge>
          <span class="cp-badge cp-badge-primary">仅超级管理员 · Re-auth + 单次确认令牌</span>
        </template>
        <template #actions>
          <span class="cp-badge" :class="isReauthenticated() ? 'cp-badge-success' : 'cp-badge-warning'">
            {{ isReauthenticated() ? '5 分钟安全重认证有效' : '恢复/维护切换将触发重认证' }}
          </span>
          <button
            type="button"
            class="cp-btn cp-btn-primary"
            :disabled="creatingBackup"
            data-testid="backup-create-btn"
            @click="handleCreateBackup"
          >
            <CpIcon name="plus" :size="16" />
            <span>{{ creatingBackup ? '创建中…' : '立即创建加密备份' }}</span>
          </button>
        </template>
      </PageHeader>

      <ConsoleSubnav :tabs="settingsTabs" aria-label="系统与个人设置导航" />

      <ErrorBanner
        :error="localError"
        :allow-retry="true"
        @retry="loadAll(currentCursor)"
        @dismiss="localError = null"
      />

      <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="backups-notice">
        {{ notice }}
      </div>

      <!-- Maintenance Mode Notice & Toggle -->
      <section
        v-if="maintenance"
        class="cp-card"
        :class="maintenance.enabled ? 'cp-notice-warning' : ''"
        aria-label="维护模式门禁状态"
        data-testid="maintenance-banner"
      >
        <div class="cp-console-header">
          <div>
            <h2 style="margin: 0; font-size: 18px">
              系统维护模式：{{ maintenance.enabled ? '已开启（允许执行隔离恢复）' : '未开启（恢复前必须先开启）' }}
            </h2>
            <p class="cp-field-help" style="margin-top: 4px">
              执行备份恢复前必须进入维护模式以停止并发变更；恢复完成后请先完成只读对账再解除维护模式。
            </p>
          </div>
          <div class="cp-row-actions">
            <input
              v-model="maintenanceReasonInput"
              type="text"
              class="cp-input-inline"
              placeholder="维护原因（可选）"
              aria-label="维护原因"
            />
            <button
              type="button"
              class="cp-btn"
              :class="maintenance.enabled ? 'cp-btn-primary' : 'cp-btn-danger'"
              :disabled="togglingMaintenance"
              data-testid="maintenance-toggle-btn"
              @click="handleToggleMaintenance(!maintenance.enabled)"
            >
              {{ togglingMaintenance ? '提交中…' : maintenance.enabled ? '退出维护模式' : '开启维护模式' }}
            </button>
          </div>
        </div>
      </section>

      <!-- Backup Schedule & Reconciliation -->
      <div class="cp-grid-2">
        <section class="cp-card" aria-label="定时备份策略">
          <h2 style="margin: 0 0 12px; font-size: 18px">定时加密备份策略</h2>
          <form class="cp-form-stack" @submit.prevent="handleSaveSchedule">
            <label class="cp-check-label" style="display: flex; align-items: center; gap: 8px; font-size: 14px">
              <input v-model="schedule.enabled" type="checkbox" />
              <span>启用定时自动加密备份</span>
            </label>
            <div class="cp-grid-2">
              <div class="cp-field-group">
                <label for="sched-cron">Cron 表达式</label>
                <input id="sched-cron" v-model="schedule.cron_expr" type="text" class="cp-input" required />
              </div>
              <div class="cp-field-group">
                <label for="sched-retain">保留份数（最低 7 份）</label>
                <input
                  id="sched-retain"
                  v-model.number="schedule.retain_count"
                  type="number"
                  min="7"
                  class="cp-input"
                  required
                />
              </div>
            </div>
            <div class="cp-field-group">
              <label for="sched-uri">外部存储 URI（可选）</label>
              <input
                id="sched-uri"
                v-model="schedule.external_storage_uri"
                type="text"
                class="cp-input"
                placeholder="s3://backup-bucket/cloudpilot"
              />
            </div>
            <div class="cp-row-actions">
              <button type="submit" class="cp-btn cp-btn-primary" :disabled="savingSchedule" data-testid="save-schedule-btn">
                {{ savingSchedule ? '保存中…' : '保存定时策略' }}
              </button>
            </div>
          </form>
        </section>

        <section v-if="reconciliation" class="cp-card" aria-label="恢复后只读对账状态" data-testid="reconciliation-panel">
          <div class="cp-console-header" style="margin-bottom: 12px">
            <h2 style="margin: 0; font-size: 18px">恢复后只读对账与写冻结门禁</h2>
            <div class="cp-row-actions">
              <span
                v-if="reconciliation.reconciliation_running"
                class="cp-badge cp-badge-warning"
                data-testid="reconciliation-running-badge"
              >
                对账扫描运行中
              </span>
              <span class="cp-badge" :class="reconciliation.mutations_paused ? 'cp-badge-danger' : 'cp-badge-success'">
                {{ reconciliation.mutations_paused ? '变更已冻结 (mutations_paused)' : '变更调度正常' }}
              </span>
            </div>
          </div>
          <div class="cp-notice-box cp-form-stack" style="gap: 6px; margin-bottom: 12px">
            <div class="cp-mobile-card-row">
              <span>冻结授权数 / 未知结果任务 / 待对账倒计时</span>
              <strong class="cp-num">
                {{ reconciliation.frozen_grants_count }} / {{ reconciliation.unknown_jobs_count }} / {{ reconciliation.reconciling_countdowns_count }}
              </strong>
            </div>
            <div class="cp-mobile-card-row">
              <span>对账扫描状态</span>
              <strong data-testid="reconciliation-running-status">
                {{ reconciliation.reconciliation_running ? '运行中 (reconciliation_running)' : '空闲' }}
              </strong>
            </div>
            <div class="cp-mobile-card-row">
              <span>最近恢复时间</span>
              <span class="cp-num" data-testid="reconciliation-last-restore">
                {{ formatDateTime(reconciliation.last_restore_at, userTimezone) }}
              </span>
            </div>
            <div class="cp-mobile-card-row">
              <span>最近对账完成时间</span>
              <span class="cp-num" data-testid="reconciliation-last-reconciled">
                {{ formatDateTime(reconciliation.last_reconciled_at, userTimezone) }}
              </span>
            </div>
            <div v-if="reconciliation.pause_reason" class="cp-field-help">
              原因：{{ reconciliation.pause_reason }}
            </div>
          </div>
          <DisabledActionHint
            v-if="resumeBlockedReason"
            id="reconcile-resume-blocked"
            :disabled="true"
            :reason="resumeBlockedReason"
            style="margin-bottom: 10px"
          />
          <div class="cp-row-actions">
            <button
              type="button"
              class="cp-btn"
              :disabled="runningReconcile || Boolean(reconciliation.reconciliation_running)"
              data-testid="reconcile-run-btn"
              @click="handleRunReconciliation"
            >
              {{ runningReconcile || reconciliation.reconciliation_running ? '对账运行中…' : '执行只读对账扫描' }}
            </button>
            <button
              type="button"
              class="cp-btn cp-btn-primary"
              :disabled="resumingMutations || !canResumeMutations"
              data-testid="reconcile-resume-btn"
              @click="handleResumeMutations"
            >
              {{ resumingMutations ? '放行中…' : '核验完成并解除写冻结' }}
            </button>
          </div>
        </section>
      </div>

      <!-- Backups Table -->
      <div v-if="loading && backups.length === 0" class="cp-form-stack" aria-busy="true">
        <div v-for="n in 3" :key="n" class="cp-skeleton-row" />
      </div>

      <EmptyState
        v-else-if="backups.length === 0"
        icon="shield"
        title="暂无加密备份记录"
        description="点击右上角「立即创建加密备份」生成首份全量加密备份。"
      />

      <div v-else class="cp-table-card">
        <div style="padding: 16px 20px 10px">
          <h2 style="margin: 0; font-size: 18px">加密备份清单</h2>
        </div>

        <div class="cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr>
                <th>备份 ID 与状态</th>
                <th>大小 / 架构版本</th>
                <th>Manifest SHA-256</th>
                <th>校验与创建时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="b in backups" :key="b.id" :data-testid="`backup-row-${b.id}`">
                <td>
                  <code class="cp-mono">{{ b.id }}</code>
                  <div class="cp-row-actions" style="margin-top: 4px">
                    <span
                      class="cp-badge"
                      :class="{
                        'cp-badge-success': b.status === 'verified' || b.status === 'ready',
                        'cp-badge-warning': b.status === 'creating',
                        'cp-badge-danger': b.status === 'failed' || b.status === 'expired',
                      }"
                    >
                      {{ b.status }}
                    </span>
                    <span class="cp-badge cp-badge-primary">{{ b.encrypted ? 'AEAD 加密' : '未加密' }}</span>
                  </div>
                </td>
                <td>
                  <div class="cp-num">{{ formatBytes(b.size_bytes) }}</div>
                  <div v-if="b.schema_version" class="cp-field-help">Schema: {{ b.schema_version }}</div>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <code class="cp-mono" style="font-size: 12px">{{ b.manifest_sha256.slice(0, 18) }}…</code>
                    <button type="button" class="cp-btn cp-btn-sm cp-btn-ghost" @click="copyToClipboard(b.manifest_sha256)">
                      复制
                    </button>
                  </div>
                </td>
                <td>
                  <div class="cp-num">创建：{{ formatDateTime(b.created_at, userTimezone) }}</div>
                  <div class="cp-field-help cp-num">
                    校验：{{ b.verified_at ? formatDateTime(b.verified_at, userTimezone) : '尚未校验' }}
                  </div>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :disabled="verifyingId === b.id || b.status === 'creating'"
                      :data-testid="`backup-verify-${b.id}`"
                      @click="handleVerifyBackup(b)"
                    >
                      {{ verifyingId === b.id ? '校验中…' : '完整性校验' }}
                    </button>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-danger"
                      :disabled="b.status === 'failed' || b.status === 'expired' || b.status === 'creating'"
                      :data-testid="`backup-restore-${b.id}`"
                      @click="openRestoreModal(b)"
                    >
                      隔离恢复
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards" style="padding: 12px">
          <article v-for="b in backups" :key="`m-${b.id}`" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <code class="cp-mono">{{ b.id }}</code>
              <span class="cp-badge">{{ b.status }}</span>
            </div>
            <div class="cp-mobile-card-row">
              <span class="cp-num">{{ formatBytes(b.size_bytes) }}</span>
              <span class="cp-num">{{ formatDateTime(b.created_at, userTimezone) }}</span>
            </div>
            <div class="cp-row-actions">
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :disabled="verifyingId === b.id || b.status === 'creating'"
                :data-testid="`backup-mobile-verify-${b.id}`"
                @click="handleVerifyBackup(b)"
              >
                {{ verifyingId === b.id ? '校验中…' : '校验' }}
              </button>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-danger"
                :disabled="b.status === 'failed' || b.status === 'expired' || b.status === 'creating'"
                :data-testid="`backup-mobile-restore-${b.id}`"
                @click="openRestoreModal(b)"
              >
                隔离恢复
              </button>
            </div>
          </article>
        </div>

        <div class="cp-pagination" style="padding: 12px 16px">
          <span class="cp-field-help cp-num">本页 {{ backups.length }} 份备份</span>
          <div class="cp-pagination-pages">
            <button type="button" class="cp-pagination-btn" :disabled="cursorStack.length === 0" @click="prevPage">
              上一页
            </button>
            <span class="cp-pagination-btn is-active" aria-current="page">{{ cursorStack.length + 1 }}</span>
            <button type="button" class="cp-pagination-btn" :disabled="!pagination?.has_more" @click="nextPage">
              下一页
            </button>
          </div>
        </div>
      </div>

      <!-- Restore Confirmation Modal -->
      <div
        v-if="restoreTarget"
        class="cp-modal-backdrop"
        role="dialog"
        aria-modal="true"
        aria-labelledby="restore-modal-title"
        data-testid="restore-modal"
        @click.self="closeRestoreModal"
      >
        <div ref="restoreDialogRef" class="cp-modal-dialog cp-form-stack">
          <h2 id="restore-modal-title" style="margin: 0; font-size: 18px; color: var(--cp-danger)">
            隔离恢复加密备份：{{ restoreTarget.id }}
          </h2>
          <div class="cp-notice-box cp-notice-danger">
            恢复操作将强制吊销全部现有会话与 API 令牌、冻结不确定授权，并暂停调度直到只读对账完成。
          </div>

          <div v-if="!maintenance?.enabled" class="cp-notice-box cp-notice-warning">
            <strong>门禁未满足：</strong>当前尚未开启维护模式，请先开启维护模式后再提交恢复。
            <div style="margin-top: 8px">
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-primary"
                data-testid="restore-enable-maint-btn"
                @click="handleToggleMaintenance(true)"
              >
                立即开启维护模式
              </button>
            </div>
          </div>

          <label class="cp-check-label" style="display: flex; align-items: center; gap: 8px; font-size: 13px">
            <input v-model="restoreEnableMaint" type="checkbox" />
            <span>确认当前处于维护模式 (<code>enable_maintenance_mode</code>)</span>
          </label>
          <label class="cp-check-label" style="display: flex; align-items: center; gap: 8px; font-size: 13px">
            <input v-model="restoreConfirmRevoke" type="checkbox" />
            <span>确认吊销全部现有会话、令牌与确认凭证 (<code>confirm_session_revocation</code>)</span>
          </label>
          <label class="cp-check-label" style="display: flex; align-items: center; gap: 8px; font-size: 13px">
            <input v-model="restoreFreezeGrants" type="checkbox" />
            <span>冻结不确定授权直至只读对账核验 (<code>freeze_uncertain_grants</code>)</span>
          </label>

          <div class="cp-field-group">
            <label for="restore-confirm-phrase">请输入 <code>RESTORE</code> 以确认高危恢复</label>
            <input
              id="restore-confirm-phrase"
              v-model="restoreConfirmText"
              type="text"
              class="cp-input"
              placeholder="RESTORE"
              data-testid="restore-confirm-input"
            />
          </div>

          <DisabledActionHint
            v-if="!canSubmitRestore"
            id="restore-submit-disabled"
            :disabled="true"
            reason="需开启维护模式、勾选必选确认项并输入 RESTORE 后才可提交（将要求 5 分钟重认证与单次确认令牌）"
          />

          <div class="cp-row-actions" style="justify-content: flex-end">
            <button ref="restoreCancelBtnRef" type="button" class="cp-btn" @click="closeRestoreModal">取消</button>
            <button
              type="button"
              class="cp-btn cp-btn-danger"
              :disabled="!canSubmitRestore || restoring"
              data-testid="restore-submit-btn"
              @click="submitRestore"
            >
              {{ restoring ? '恢复提交中…' : '重认证并执行隔离恢复' }}
            </button>
          </div>
        </div>
      </div>
    </template>
  </section>
</template>
