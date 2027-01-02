<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import { acquireConfirmationToken, consoleApi, ensureRecentReauth } from '../api'
import ConsoleSubnav, { type ConsoleSubnavTab } from '../components/ConsoleSubnav.vue'
import '../console.css'
import {
  canResumeReconciledMutations,
  formatDateTime,
  formatDurationSeconds,
  getReconciliationResumeBlockReason,
  isCloudMetadataTarget,
  isValidCidrSyntax,
} from '../helpers'

const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const userTimezone = computed(() => auth.state.user?.timezone || 'Asia/Shanghai')

const settingsTabs = computed<ConsoleSubnavTab[]>(() => {
  const base: ConsoleSubnavTab[] = [
    { label: '个人资料与偏好', to: '/settings' },
    { label: '我的配额', to: '/settings/quotas' },
    { label: '多因素与会话', to: '/settings/security' },
    { label: 'API 令牌', to: '/settings/tokens' },
  ]
  if (isSuperAdmin.value) {
    base.push({ label: '加密备份与恢复', to: '/settings/backups' })
  }
  base.push({ label: '系统信息与健康', to: '/settings/system' })
  return base
})

const loading = ref(true)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const validationError = ref('')

// Shared (all roles)
const sysInfo = ref<ApiSchemas['SystemInfo'] | null>(null)
const healthLive = ref<ApiSchemas['HealthStatus'] | null>(null)
const healthReady = ref<ApiSchemas['HealthStatus'] | null>(null)

// Admin-only state
const metrics = ref<Record<string, unknown> | null>(null)
const maintenance = ref<ApiSchemas['MaintenanceStatus'] | null>(null)
const maintenanceReason = ref('')
const togglingMaint = ref(false)

const reconciliation = ref<ApiSchemas['ReconciliationState'] | null>(null)
const runningRecon = ref(false)
const resumingMutations = ref(false)

const allowlistCidrs = ref<string[]>([])
const newCidr = ref('')
const savingAllowlist = ref(false)

const canResumeMutations = computed(() => canResumeReconciledMutations(reconciliation.value))
const resumeBlockedReason = computed(() => getReconciliationResumeBlockReason(reconciliation.value))

function clearAdminState() {
  metrics.value = null
  maintenance.value = null
  maintenanceReason.value = ''
  reconciliation.value = null
  allowlistCidrs.value = []
  newCidr.value = ''
  validationError.value = ''
}

async function loadSystemData() {
  loading.value = true
  localError.value = null
  try {
    const [infoRes, liveRes, readyRes] = await Promise.all([
      consoleApi.getSystemInfo(),
      consoleApi.getHealthLive(),
      consoleApi.getHealthReady(),
    ])
    sysInfo.value = infoRes
    healthLive.value = liveRes
    healthReady.value = readyRes

    if (isSuperAdmin.value) {
      const [metricsRes, maintRes, reconRes, egressRes] = await Promise.all([
        consoleApi.getSystemMetrics(),
        consoleApi.getMaintenanceStatus(),
        consoleApi.getReconciliationState(),
        consoleApi.getEgressAllowlist(),
      ])
      metrics.value = metricsRes
      maintenance.value = maintRes
      maintenanceReason.value = maintRes.reason ?? ''
      reconciliation.value = reconRes
      allowlistCidrs.value = [...egressRes.allowed_cidrs]
    } else {
      clearAdminState()
    }
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function handleToggleMaintenance(nextEnabled: boolean) {
  if (!isSuperAdmin.value) return
  const params = {
    enabled: nextEnabled,
    reason: maintenanceReason.value.trim() || null,
  }
  togglingMaint.value = true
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
    if (sysInfo.value) {
      sysInfo.value = { ...sysInfo.value, maintenance_mode: maintenance.value.enabled }
    }
    notice.value = maintenance.value.enabled ? '系统维护模式已开启。' : '系统维护模式已关闭。'
    auth.announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    togglingMaint.value = false
  }
}

async function handleRunReconciliation() {
  if (!isSuperAdmin.value) return
  const params = {
    account_ids: null,
    include_dns: true,
    include_jobs: true,
    reason: 'System info admin reconciliation scan',
  }
  runningRecon.value = true
  localError.value = null
  try {
    const token = await acquireConfirmationToken({
      action: 'system.reconciliation.run',
      actionLabel: '触发只读对账扫描',
      resources: [],
      params,
    })
    if (!token) return
    const res = await consoleApi.runReconciliation(params, token)
    notice.value = res.message || `只读对账扫描已入队 (${res.job_id ?? res.status})。`
    auth.announceStatus(notice.value, 'polite')
    reconciliation.value = await consoleApi.getReconciliationState()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    runningRecon.value = false
  }
}

async function handleResumeMutations() {
  if (!isSuperAdmin.value) return
  const params = {
    confirm_reconciliation_reviewed: true,
    note: 'Resumed from SystemInfoView',
  }
  resumingMutations.value = true
  localError.value = null
  try {
    const token = await acquireConfirmationToken({
      action: 'system.reconciliation.resume',
      actionLabel: '解除写冻结并恢复变更调度',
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

function addCidr() {
  validationError.value = ''
  const val = newCidr.value.trim()
  if (!val) return
  if (isCloudMetadataTarget(val)) {
    validationError.value = '安全拦截：永不允许将云元数据地址（169.254.169.254 / 169.254.0.0/16）加入出站白名单。'
    return
  }
  if (!isValidCidrSyntax(val)) {
    validationError.value = `「${val}」不是有效的 IPv4/IPv6 CIDR 格式（例如 10.20.0.0/16 或 192.168.1.50/32）。`
    return
  }
  if (!allowlistCidrs.value.includes(val)) {
    allowlistCidrs.value = [...allowlistCidrs.value, val]
  }
  newCidr.value = ''
}

function removeCidr(cidr: string) {
  allowlistCidrs.value = allowlistCidrs.value.filter((c) => c !== cidr)
}

async function saveAllowlist() {
  if (!isSuperAdmin.value) return
  validationError.value = ''
  if (allowlistCidrs.value.some(isCloudMetadataTarget)) {
    validationError.value = '安全拦截：列表包含禁止的云元数据网段，无法保存。'
    return
  }
  const ok = await ensureRecentReauth('更新管理员显式内网出站白名单')
  if (!ok) return
  savingAllowlist.value = true
  localError.value = null
  try {
    const saved = await consoleApi.updateEgressAllowlist({
      allowed_cidrs: allowlistCidrs.value,
      block_cloud_metadata: true,
    })
    allowlistCidrs.value = [...saved.allowed_cidrs]
    notice.value = '显式内网出站白名单已保存（云元数据访问保持永久阻断）。'
    auth.announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    savingAllowlist.value = false
  }
}

watch(isSuperAdmin, (admin) => {
  if (!admin) {
    clearAdminState()
    return
  }
  void loadSystemData()
})

onMounted(() => {
  void loadSystemData()
})
</script>

<template>
  <section class="cp-page" data-testid="system-info-page">
    <PageHeader
      title="系统信息、维护模式与健康状态"
      :subtitle="
        isSuperAdmin
          ? '查看版本架构与健康探针，管理维护模式、恢复后只读对账与显式内网出站白名单（永不允许 169.254.169.254）'
          : '查看系统版本、运行时间与存活/就绪健康探针状态'
      "
    >
      <template #badge>
        <span class="cp-badge cp-badge-primary">
          {{ isSuperAdmin ? '管理员系统治理视图' : '系统版本与健康只读视图' }}
        </span>
      </template>
      <template #actions>
        <DisabledActionHint
          v-if="!isSuperAdmin"
          id="system-admin-disabled"
          :disabled="true"
          reason="维护模式、只读对账与出站内网白名单仅限超级管理员操作"
        />
        <button type="button" class="cp-btn" :disabled="loading" data-testid="system-refresh-btn" @click="loadSystemData">
          <CpIcon name="refresh" :size="16" />
          <span>{{ loading ? '刷新中…' : '刷新状态' }}</span>
        </button>
      </template>
    </PageHeader>

    <ConsoleSubnav :tabs="settingsTabs" aria-label="系统与个人设置导航" />

    <ErrorBanner
      :error="localError"
      :allow-retry="true"
      @retry="loadSystemData"
      @dismiss="localError = null"
    />

    <div v-if="validationError" class="cp-notice-box cp-notice-danger" role="alert" data-testid="system-validation-error">
      {{ validationError }}
    </div>

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="system-notice">
      {{ notice }}
    </div>

    <div v-if="loading && !sysInfo" class="cp-grid-2" aria-busy="true">
      <div class="cp-skeleton-card" />
      <div class="cp-skeleton-card" />
    </div>

    <template v-else>
      <div class="cp-grid-2">
        <section v-if="sysInfo" class="cp-card" aria-label="版本与运行时信息" data-testid="system-version-card">
          <h2 style="margin: 0 0 12px; font-size: 18px">版本与功能开关</h2>
          <div class="cp-form-stack" style="gap: 10px">
            <div class="cp-mobile-card-row">
              <span>版本 / Commit</span>
              <code class="cp-mono">{{ sysInfo.version }} ({{ sysInfo.git_commit }})</code>
            </div>
            <div class="cp-mobile-card-row">
              <span>CPU 架构</span>
              <code class="cp-mono">{{ sysInfo.arch }}</code>
            </div>
            <div class="cp-mobile-card-row">
              <span>运行时长</span>
              <strong class="cp-num">{{ formatDurationSeconds(sysInfo.uptime_seconds) }}</strong>
            </div>
            <div class="cp-mobile-card-row">
              <span>维护模式</span>
              <span class="cp-badge" :class="sysInfo.maintenance_mode ? 'cp-badge-warning' : 'cp-badge-success'">
                {{ sysInfo.maintenance_mode ? '维护中' : '正常运行' }}
              </span>
            </div>
            <div class="cp-mobile-card-row">
              <span>初始化 / DNS / 通知模块</span>
              <span>
                {{ sysInfo.bootstrapped ? '已初始化' : '未初始化' }} ·
                DNS {{ sysInfo.dns_enabled ? '开启' : '关闭' }} ·
                通知 {{ sysInfo.notifications_enabled ? '开启' : '关闭' }}
              </span>
            </div>
          </div>
        </section>

        <section class="cp-card" aria-label="健康检查探针" data-testid="system-health-card">
          <h2 style="margin: 0 0 12px; font-size: 18px">健康检查探针 (Live / Ready)</h2>
          <div class="cp-form-stack" style="gap: 10px">
            <div v-if="healthLive" class="cp-notice-box">
              <div class="cp-mobile-card-row">
                <strong>存活探针 (/health/live)</strong>
                <span class="cp-badge" :class="healthLive.status === 'ok' ? 'cp-badge-success' : 'cp-badge-danger'">
                  {{ healthLive.status }}
                </span>
              </div>
              <div v-for="(val, key) in healthLive.checks" :key="`live-${key}`" class="cp-mobile-card-row">
                <span>{{ key }}</span>
                <code class="cp-mono">{{ val }}</code>
              </div>
            </div>

            <div v-if="healthReady" class="cp-notice-box">
              <div class="cp-mobile-card-row">
                <strong>就绪探针 (/health/ready)</strong>
                <span
                  class="cp-badge"
                  :class="
                    healthReady.status === 'ok'
                      ? 'cp-badge-success'
                      : healthReady.status === 'degraded'
                        ? 'cp-badge-warning'
                        : 'cp-badge-danger'
                  "
                >
                  {{ healthReady.status }}
                </span>
              </div>
              <div v-for="(val, key) in healthReady.checks" :key="`ready-${key}`" class="cp-mobile-card-row">
                <span>{{ key }}</span>
                <code class="cp-mono">{{ val }}</code>
              </div>
            </div>
          </div>
        </section>
      </div>

      <!-- Admin-only operational controls -->
      <template v-if="isSuperAdmin">
        <div class="cp-grid-2" data-testid="system-admin-controls">
          <section v-if="maintenance" class="cp-card" aria-label="维护模式控制">
            <div class="cp-console-header" style="margin-bottom: 12px">
              <h2 style="margin: 0; font-size: 18px">维护模式控制 (Re-auth + 确认令牌)</h2>
              <span class="cp-badge" :class="maintenance.enabled ? 'cp-badge-warning' : 'cp-badge-success'">
                {{ maintenance.enabled ? '已开启' : '未开启' }}
              </span>
            </div>
            <div class="cp-form-stack">
              <div class="cp-field-group">
                <label for="sys-maint-reason">维护原因说明</label>
                <input
                  id="sys-maint-reason"
                  v-model="maintenanceReason"
                  type="text"
                  class="cp-input"
                  maxlength="500"
                  placeholder="例如 例行数据库备份恢复演练"
                />
              </div>
              <p class="cp-field-help cp-num">
                最后更新：{{ formatDateTime(maintenance.updated_at, userTimezone) }}
              </p>
              <div class="cp-row-actions">
                <button
                  type="button"
                  class="cp-btn"
                  :class="maintenance.enabled ? 'cp-btn-primary' : 'cp-btn-danger'"
                  :disabled="togglingMaint"
                  data-testid="sys-maint-toggle-btn"
                  @click="handleToggleMaintenance(!maintenance.enabled)"
                >
                  {{ togglingMaint ? '执行中…' : maintenance.enabled ? '关闭维护模式' : '开启维护模式' }}
                </button>
              </div>
            </div>
          </section>

          <section v-if="reconciliation" class="cp-card" aria-label="恢复后只读对账" data-testid="sys-reconciliation-card">
            <div class="cp-console-header" style="margin-bottom: 12px">
              <h2 style="margin: 0; font-size: 18px">只读对账与变更门禁</h2>
              <div class="cp-row-actions">
                <span
                  v-if="reconciliation.reconciliation_running"
                  class="cp-badge cp-badge-warning"
                  data-testid="sys-recon-running-badge"
                >
                  对账运行中
                </span>
                <span class="cp-badge" :class="reconciliation.mutations_paused ? 'cp-badge-danger' : 'cp-badge-success'">
                  {{ reconciliation.mutations_paused ? '写操作已冻结' : '允许写操作' }}
                </span>
              </div>
            </div>
            <div class="cp-notice-box cp-form-stack" style="gap: 6px; margin-bottom: 12px">
              <div class="cp-mobile-card-row">
                <span>冻结授权 / 未知任务 / 待对账倒计时</span>
                <strong class="cp-num">
                  {{ reconciliation.frozen_grants_count }} / {{ reconciliation.unknown_jobs_count }} / {{ reconciliation.reconciling_countdowns_count }}
                </strong>
              </div>
              <div class="cp-mobile-card-row">
                <span>对账运行状态</span>
                <strong data-testid="sys-recon-running-status">
                  {{ reconciliation.reconciliation_running ? '运行中 (reconciliation_running)' : '空闲' }}
                </strong>
              </div>
              <div class="cp-mobile-card-row">
                <span>最近恢复时间</span>
                <span class="cp-num" data-testid="sys-recon-last-restore">
                  {{ formatDateTime(reconciliation.last_restore_at, userTimezone) }}
                </span>
              </div>
              <div class="cp-mobile-card-row">
                <span>最近对账时间</span>
                <span class="cp-num" data-testid="sys-recon-last-reconciled">
                  {{ formatDateTime(reconciliation.last_reconciled_at, userTimezone) }}
                </span>
              </div>
            </div>
            <DisabledActionHint
              v-if="resumeBlockedReason"
              id="sys-recon-resume-blocked"
              :disabled="true"
              :reason="resumeBlockedReason"
              style="margin-bottom: 10px"
            />
            <div class="cp-row-actions">
              <button
                type="button"
                class="cp-btn"
                :disabled="runningRecon || Boolean(reconciliation.reconciliation_running)"
                data-testid="sys-recon-run-btn"
                @click="handleRunReconciliation"
              >
                {{ runningRecon || reconciliation.reconciliation_running ? '对账运行中…' : '触发只读对账' }}
              </button>
              <button
                type="button"
                class="cp-btn cp-btn-primary"
                :disabled="resumingMutations || !canResumeMutations"
                data-testid="sys-recon-resume-btn"
                @click="handleResumeMutations"
              >
                {{ resumingMutations ? '处理中…' : '解除写冻结' }}
              </button>
            </div>
          </section>
        </div>

        <section class="cp-card" aria-label="显式内网出站白名单" data-testid="egress-allowlist-card">
          <div class="cp-console-header" style="margin-bottom: 12px">
            <div>
              <h2 style="margin: 0; font-size: 18px">显式内网出站白名单 (Egress Allowlist)</h2>
              <p class="cp-console-subtitle">
                仅允许自建 Bark / SMTP / Webhook 访问以下显式配置的私有网段；云元数据地址 <code>169.254.169.254</code> 保持永久硬阻断。
              </p>
            </div>
            <span class="cp-badge cp-badge-success">block_cloud_metadata: true</span>
          </div>

          <div class="cp-row-actions" style="margin-bottom: 12px">
            <label for="egress-cidr-input" class="sr-only">新增私有 CIDR</label>
            <input
              id="egress-cidr-input"
              v-model="newCidr"
              type="text"
              class="cp-input-inline"
              style="min-width: 240px"
              placeholder="例如 10.20.0.0/16 或 192.168.10.5/32"
              data-testid="egress-cidr-input"
            />
            <button type="button" class="cp-btn" data-testid="egress-add-btn" @click="addCidr">
              添加 CIDR
            </button>
            <button
              type="button"
              class="cp-btn cp-btn-primary"
              :disabled="savingAllowlist"
              data-testid="egress-save-btn"
              @click="saveAllowlist"
            >
              {{ savingAllowlist ? '保存中…' : '保存白名单（需 Re-auth）' }}
            </button>
          </div>

          <EmptyState
            v-if="allowlistCidrs.length === 0"
            icon="shield"
            title="未配置显式允许的内网 CIDR"
            description="所有内网出站请求默认拒绝，可按需添加私有网段。"
          />
          <div v-else class="cp-chip-list" data-testid="egress-cidr-list">
            <span v-for="cidr in allowlistCidrs" :key="cidr" class="cp-badge cp-badge-primary">
              <code class="cp-mono">{{ cidr }}</code>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-ghost"
                style="min-height: 22px; padding: 0 6px; margin-left: 4px"
                :aria-label="`移除 ${cidr}`"
                @click="removeCidr(cidr)"
              >
                ×
              </button>
            </span>
          </div>
        </section>

        <section v-if="metrics" class="cp-card" aria-label="受限系统运行指标" data-testid="system-metrics-card">
          <h2 style="margin: 0 0 10px; font-size: 18px">系统运行可观测性指标</h2>
          <pre class="cp-code-box">{{ JSON.stringify(metrics, null, 2) }}</pre>
        </section>
      </template>
    </template>
  </section>
</template>
