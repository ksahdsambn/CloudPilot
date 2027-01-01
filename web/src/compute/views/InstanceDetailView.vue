<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, generateIdempotencyKey, type ApiSchemas } from '@/api/client'
import { announceStatus, markDataFresh, subscribeSseEvents, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal, { type ConfirmDangerPayload } from '@/shell/ConfirmDangerModal.vue'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import ComputeModal from '../components/ComputeModal.vue'
import { acquireComputeConfirmationToken, computeApi } from '../api'
import {
  copyToClipboard,
  countdownStatusMeta,
  formatBytes,
  formatTagsInput,
  formatUtcDateTime,
  instanceStateMeta,
  isValidCidrList,
  jobStatusMeta,
  lockTypeMeta,
  parseTagsInput,
  snapshotStateMeta,
} from '../helpers'
import '../compute.css'

const route = useRoute()
const auth = useAuthStore()
const isReadonly = computed(() => auth.isReadonly.value)
const canWrite = computed(() => auth.canAccess(['super_admin', 'member']))
const instanceId = computed(() => String(route.params.id || ''))

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const updatedAt = ref<string | null>(null)

const instance = ref<ApiSchemas['InstanceDetail'] | null>(null)
const myQuota = ref<ApiSchemas['UserQuota'] | null>(null)
const ipHistory = ref<ApiSchemas['IpHistoryItem'][]>([])
const firewallState = ref<ApiSchemas['InstanceFirewallState'] | null>(null)
const firewallTemplates = ref<ApiSchemas['FirewallTemplate'][]>([])
const accessDetails = ref<ApiSchemas['InstanceAccessDetails'] | null>(null)
const revealedRdp = ref<ApiSchemas['RevealRdpPasswordResponse'] | null>(null)
const snapshots = ref<ApiSchemas['SnapshotItem'][]>([])
const disks = ref<ApiSchemas['DiskItem'][]>([])
const trafficSummary = ref<ApiSchemas['InstanceTrafficSummary'] | null>(null)
const breakerLocks = ref<ApiSchemas['BreakerLock'][]>([])
const countdowns = ref<ApiSchemas['DestructionCountdown'][]>([])
const dnsBindings = ref<ApiSchemas['DnsBinding'][]>([])
const trafficRules = ref<ApiSchemas['TrafficRule'][]>([])

const activeTab = ref<'overview' | 'console' | 'firewall' | 'storage' | 'traffic_dns'>('overview')

// Metadata editor
const editMetaOpen = ref(false)
const editMetaForm = reactive({
  alias: '',
  tagsInput: '',
})
const metaBusy = ref(false)

// Firewall editor
const editableRules = ref<ApiSchemas['FirewallRule'][]>([])
const preserveUnselected = ref(true)
const selectedFwTemplateId = ref('')
const firewallBusy = ref(false)
const newRule = reactive({
  protocol: 'tcp' as ApiSchemas['FirewallRule']['protocol'],
  from_port: 443,
  to_port: 443,
  cidrs: '0.0.0.0/0',
  ipv6_cidrs: '',
})

// Quick Snapshot modal
const snapModalOpen = ref(false)
const snapName = ref('')
const snapBusy = ref(false)

// Apply Policy modal
const policyModalOpen = ref(false)
const selectedPolicyId = ref('')

// Extend countdown modal
const extendModalOpen = ref(false)
const extendTarget = ref<ApiSchemas['DestructionCountdown'] | null>(null)
const extendMinutes = ref(60)
const extendReason = ref('')
const extendBusy = ref(false)

// Danger confirm modal (unmonitor vs destroy vs unlock)
const dangerOpen = ref(false)
const dangerMode = ref<'remove_monitoring' | 'destroy' | 'high_risk'>('remove_monitoring')
const dangerActionKind = ref<'remove_monitoring' | 'destroy' | 'unlock_protection' | 'enable_auto_destroy'>('remove_monitoring')
const dangerBusy = ref(false)

let unsubSse: (() => void) | null = null

const instanceBreakers = computed(() =>
  breakerLocks.value.filter(
    (b) => b.instance_id === instanceId.value && b.status !== 'clear' && b.status !== 'released',
  ),
)

const instanceCountdowns = computed(() =>
  countdowns.value.filter((c) => c.instance_id === instanceId.value),
)

const activeCountdowns = computed(() =>
  instanceCountdowns.value.filter((c) => c.status !== 'cancelled' && c.status !== 'completed'),
)

const instanceSnapshots = computed(() =>
  snapshots.value.filter((s) => s.source_instance_id === instanceId.value),
)

const instanceDisks = computed(() =>
  disks.value.filter((d) => d.attached_instance_id === instanceId.value),
)

const instanceDnsBindings = computed(() =>
  dnsBindings.value.filter((b) => b.instance_id === instanceId.value),
)

const allowDestroy = computed(() => {
  if (myQuota.value && myQuota.value.allow_destroy === false) return false
  return true
})

const startDisabled = computed(
  () =>
    isReadonly.value ||
    Boolean(instance.value?.active_lock_types.includes('breaker')) ||
    instanceBreakers.value.length > 0,
)

const rotateIpDisabled = computed(
  () =>
    isReadonly.value ||
    Boolean(instance.value?.is_static_ip) ||
    instance.value?.ip_address_type === 'ipv6',
)

async function loadAll(isManualRefresh = false) {
  if (!instanceId.value) return
  if (isManualRefresh) refreshing.value = true
  else loading.value = true
  localError.value = null
  try {
    const inst = await computeApi.getInstance(instanceId.value)
    instance.value = inst
    editMetaForm.alias = inst.alias
    editMetaForm.tagsInput = formatTagsInput(inst.tags)

    const [
      quotaRes,
      ipRes,
      fwRes,
      fwTplRes,
      snapRes,
      diskRes,
      trafRes,
      brkRes,
      cdRes,
      dnsRes,
      ruleRes,
    ] = await Promise.all([
      computeApi.getMyQuotas().catch(() => null),
      computeApi.getInstanceIpHistory(instanceId.value, { limit: 50 }).catch(() => ({ items: [] })),
      computeApi.getInstanceFirewall(instanceId.value).catch(() => null),
      computeApi.listFirewallTemplates({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listSnapshots({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listDisks({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.getInstanceTraffic(instanceId.value).catch(() => null),
      computeApi.listBreakerLocks({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listDestructionCountdowns({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listDnsBindings({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listTrafficRules({ limit: 100 }).catch(() => ({ items: [] })),
    ])

    myQuota.value = quotaRes
    ipHistory.value = ipRes.items
    firewallState.value = fwRes
    editableRules.value = fwRes ? JSON.parse(JSON.stringify(fwRes.rules)) : []
    firewallTemplates.value = fwTplRes.items
    snapshots.value = snapRes.items
    disks.value = diskRes.items
    trafficSummary.value = trafRes
    breakerLocks.value = brkRes.items
    countdowns.value = cdRes.items
    dnsBindings.value = dnsRes.items
    trafficRules.value = ruleRes.items

    if (canWrite.value) {
      accessDetails.value = await computeApi.getInstanceAccess(instanceId.value).catch(() => null)
    } else {
      accessDetails.value = null
    }

    const ts = new Date().toISOString()
    updatedAt.value = ts
    markDataFresh(ts)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
    refreshing.value = false
  }
}

async function runAction(action: ApiSchemas['InstanceActionType'], extra?: Partial<ApiSchemas['InstanceActionRequest']>) {
  if (!instance.value || isReadonly.value) return
  if (action === 'remove_monitoring') {
    dangerActionKind.value = 'remove_monitoring'
    dangerMode.value = 'remove_monitoring'
    dangerOpen.value = true
    return
  }
  if (action === 'destroy') {
    dangerActionKind.value = 'destroy'
    dangerMode.value = 'destroy'
    dangerOpen.value = true
    return
  }

  localError.value = null
  try {
    const res = await computeApi.executeInstanceAction(
      instance.value.id,
      {
        action,
        expected_generation: instance.value.generation,
        snapshot_before_destroy: false,
        cleanup_dns: false,
        cleanup_static_ip: false,
        ...extra,
      },
      { idempotencyKey: generateIdempotencyKey() },
    )
    notice.value = `已提交动作「${action}」（任务 ID: ${res.job_id || 'accepted'}）。`
    announceStatus(notice.value, 'polite')
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

function requestUnlockProtection() {
  if (!instance.value || isReadonly.value) return
  dangerActionKind.value = 'unlock_protection'
  dangerMode.value = 'high_risk'
  dangerOpen.value = true
}

function requestToggleAutoDestroy(enable: boolean) {
  if (!instance.value || isReadonly.value) return
  if (enable) {
    dangerActionKind.value = 'enable_auto_destroy'
    dangerMode.value = 'high_risk'
    dangerOpen.value = true
  } else {
    void updateProtectionDirect({ auto_destroy_authorized: false })
  }
}

async function updateProtectionDirect(body: ApiSchemas['UpdateInstanceRequest'], confirmationToken?: string) {
  if (!instance.value) return
  localError.value = null
  try {
    instance.value = await computeApi.updateInstance(instance.value.id, body, confirmationToken)
    notice.value = '实例保护配置已更新。'
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function handleSaveMeta() {
  if (!instance.value || isReadonly.value) return
  metaBusy.value = true
  localError.value = null
  try {
    instance.value = await computeApi.updateInstance(instance.value.id, {
      alias: editMetaForm.alias.trim() || undefined,
      tags: parseTagsInput(editMetaForm.tagsInput),
    })
    editMetaOpen.value = false
    notice.value = '实例别名与标签已更新。'
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    metaBusy.value = false
  }
}

async function handleConfirmDanger(payload: ConfirmDangerPayload) {
  if (!instance.value) return
  const inst = instance.value
  dangerBusy.value = true
  localError.value = null
  try {
    if (dangerActionKind.value === 'remove_monitoring') {
      const res = await computeApi.executeInstanceAction(
        inst.id,
        {
          action: 'remove_monitoring',
          expected_generation: inst.generation,
          snapshot_before_destroy: false,
          cleanup_dns: payload.dnsPolicy === 'cleanup',
          cleanup_static_ip: false,
        },
        { idempotencyKey: generateIdempotencyKey() },
      )
      dangerOpen.value = false
      notice.value = `已将「${inst.alias}」移出面板监控（AWS 云端实例仍在运行并继续计费；任务: ${res.job_id || 'accepted'}）。`
      announceStatus(notice.value, 'polite')
    } else if (dangerActionKind.value === 'destroy') {
      const cleanupDiskIds = payload.cleanupAttachedDisks
        ? instanceDisks.value.map((d) => d.id)
        : []
      const actionParams = {
        instance_id: inst.id,
        priority_lane: 'protection_critical',
        snapshot_before_destroy: payload.createSnapshotFirst,
        cleanup_dns: payload.cleanupManagedDns,
        cleanup_static_ip: payload.cleanupStaticIp,
        cleanup_disk_ids: cleanupDiskIds,
        reason: null,
      }
      const token = await acquireComputeConfirmationToken({
        action: 'destroy',
        actionLabel: `永久销毁云端实例「${inst.alias}」`,
        resources: [
          { resource_type: 'instance', resource_id: inst.id, generation: inst.generation },
        ],
        params: actionParams,
      })
      if (!token) {
        dangerBusy.value = false
        return
      }
      const res = await computeApi.executeInstanceAction(
        inst.id,
        {
          action: 'destroy',
          expected_generation: inst.generation,
          snapshot_before_destroy: payload.createSnapshotFirst,
          cleanup_dns: payload.cleanupManagedDns,
          cleanup_static_ip: payload.cleanupStaticIp,
          cleanup_disk_ids: cleanupDiskIds.length > 0 ? cleanupDiskIds : undefined,
        },
        { confirmationToken: token, idempotencyKey: generateIdempotencyKey() },
      )
      dangerOpen.value = false
      notice.value = `已提交「${inst.alias}」永久销毁任务（${res.job_id || 'accepted'}）。`
      announceStatus(notice.value, 'assertive')
    } else if (dangerActionKind.value === 'unlock_protection') {
      const body: ApiSchemas['UpdateInstanceRequest'] = { protection_locked: false }
      const token = await acquireComputeConfirmationToken({
        action: 'instance.patch',
        actionLabel: `解除实例「${inst.alias}」销毁保护锁`,
        resources: [
          { resource_type: 'instance', resource_id: inst.id, generation: inst.generation },
        ],
        params: {
          instance_id: inst.id,
          alias: null,
          tags: null,
          notes: null,
          protection_locked: false,
          auto_destroy_authorized: null,
          expected_generation: null,
        },
      })
      if (!token) {
        dangerBusy.value = false
        return
      }
      await updateProtectionDirect(body, token)
      dangerOpen.value = false
    } else if (dangerActionKind.value === 'enable_auto_destroy') {
      const body: ApiSchemas['UpdateInstanceRequest'] = { auto_destroy_authorized: true }
      const token = await acquireComputeConfirmationToken({
        action: 'instance.patch',
        actionLabel: `授权实例「${inst.alias}」允许自动销毁`,
        resources: [
          { resource_type: 'instance', resource_id: inst.id, generation: inst.generation },
        ],
        params: {
          instance_id: inst.id,
          alias: null,
          tags: null,
          notes: null,
          protection_locked: null,
          auto_destroy_authorized: true,
          expected_generation: null,
        },
      })
      if (!token) {
        dangerBusy.value = false
        return
      }
      await updateProtectionDirect(body, token)
      dangerOpen.value = false
    }
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    dangerBusy.value = false
  }
}

async function handleRevealRdp() {
  if (!instance.value || isReadonly.value) return
  localError.value = null
  try {
    const body: ApiSchemas['RevealRdpPasswordRequest'] = {
      expected_generation: instance.value.generation,
    }
    const token = await acquireComputeConfirmationToken({
      action: 'reveal_rdp',
      actionLabel: `解密获取实例「${instance.value.alias}」明文 RDP 密码`,
      resources: [
        {
          resource_type: 'instance',
          resource_id: instance.value.id,
          generation: instance.value.generation,
        },
      ],
      params: body,
    })
    if (!token) return
    revealedRdp.value = await computeApi.revealInstanceRdpPassword(instance.value.id, body, token)
    notice.value = '已一次性解密获取 Windows RDP 明文密码（请勿缓存或记录到日志）。'
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

function addFirewallRule() {
  const cidrs = newRule.cidrs
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  const ipv6Cidrs = newRule.ipv6_cidrs
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)

  if (cidrs.length > 0 && !isValidCidrList(cidrs, false)) {
    localError.value = new ApiError({
      status: 422,
      code: 'INVALID_CIDR',
      message: 'IPv4 CIDR 格式不合法（示例：0.0.0.0/0 或 203.0.113.0/24）',
      requestId: '',
      retryable: false,
    })
    return
  }
  if (ipv6Cidrs.length > 0 && !isValidCidrList(ipv6Cidrs, true)) {
    localError.value = new ApiError({
      status: 422,
      code: 'INVALID_IPV6_CIDR',
      message: 'IPv6 CIDR 格式不合法（示例：::/0）',
      requestId: '',
      retryable: false,
    })
    return
  }

  editableRules.value.push({
    protocol: newRule.protocol,
    from_port: Number(newRule.from_port),
    to_port: Number(newRule.to_port),
    cidrs,
    ipv6_cidrs: ipv6Cidrs.length > 0 ? ipv6Cidrs : undefined,
  })
}

function removeFirewallRule(idx: number) {
  editableRules.value.splice(idx, 1)
}

function applyFirewallTemplate() {
  const tpl = firewallTemplates.value.find((t) => t.id === selectedFwTemplateId.value)
  if (!tpl) return
  if (preserveUnselected.value) {
    editableRules.value = [...editableRules.value, ...JSON.parse(JSON.stringify(tpl.rules))]
  } else {
    editableRules.value = JSON.parse(JSON.stringify(tpl.rules))
  }
  notice.value = `已将模板「${tpl.name}」规则加载到编辑区，请点击保存以同步至 AWS 并回读校验。`
}

async function saveFirewall() {
  if (!instance.value || isReadonly.value) return
  firewallBusy.value = true
  localError.value = null
  try {
    const res = await computeApi.updateInstanceFirewall(instance.value.id, {
      rules: editableRules.value,
      expected_version: firewallState.value?.version ?? 1,
      preserve_unselected: preserveUnselected.value,
    })
    notice.value = `已提交防火墙更新并触发云端回读校验（任务: ${res.job_id || 'accepted'}）。`
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    firewallBusy.value = false
  }
}

async function handleCreateSnapshot() {
  if (!instance.value || isReadonly.value || !snapName.value.trim()) return
  snapBusy.value = true
  localError.value = null
  try {
    const res = await computeApi.createSnapshot({
      instance_id: instance.value.id,
      name: snapName.value.trim(),
    })
    snapModalOpen.value = false
    snapName.value = ''
    notice.value = `已提交手动快照任务（${res.job_id || 'accepted'}）。`
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    snapBusy.value = false
  }
}

async function handleRefreshTraffic() {
  if (!instance.value || isReadonly.value) return
  localError.value = null
  try {
    const res = await computeApi.refreshInstanceTraffic(instance.value.id)
    notice.value = `已触发流量数据刷新（任务: ${res.job_id || 'accepted'}）。`
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

function openExtendCountdown(cd: ApiSchemas['DestructionCountdown']) {
  extendTarget.value = cd
  extendMinutes.value = 60
  extendReason.value = ''
  extendModalOpen.value = true
}

async function submitExtendCountdown() {
  if (!extendTarget.value || isReadonly.value) return
  extendBusy.value = true
  localError.value = null
  try {
    await computeApi.extendDestructionCountdown(extendTarget.value.id, {
      extend_minutes: Number(extendMinutes.value) || 60,
      expected_version: extendTarget.value.version,
      reason: extendReason.value.trim() || null,
    })
    extendModalOpen.value = false
    notice.value = '已延期待销毁倒计时。'
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    extendBusy.value = false
  }
}

async function handleCancelCountdown(cd: ApiSchemas['DestructionCountdown']) {
  if (isReadonly.value) return
  localError.value = null
  try {
    await computeApi.cancelDestructionCountdown(cd.id)
    notice.value = `已取消待销毁倒计时 ${cd.id}。`
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

watch(
  () => route.params.id,
  () => {
    revealedRdp.value = null
    void loadAll()
  },
)

onMounted(async () => {
  await loadAll()
  unsubSse = subscribeSseEvents((ev) => {
    if (
      ev.event_type.startsWith('instance.') ||
      ev.event_type === 'countdown.updated' ||
      ev.event_type === 'traffic.breaker_updated'
    ) {
      void loadAll(true)
    }
  })
})

onBeforeUnmount(() => {
  unsubSse?.()
})
</script>

<template>
  <div class="cp-compute-page" data-testid="instance-detail-view">
    <header class="cp-compute-header">
      <div class="cp-compute-title-group">
        <h1>
          {{ instance ? instance.alias : '服务器详情' }}
        </h1>
        <p v-if="instance" class="cp-compute-subtitle">
          <code>{{ instance.cloud_name }}</code> · ARN: <code>{{ instance.cloud_arn }}</code> · 代次 (generation): <strong>{{ instance.generation }}</strong>
        </p>
      </div>
      <div class="cp-compute-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="实例同步" />
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          :disabled="refreshing"
          data-testid="detail-refresh-btn"
          @click="loadAll(true)"
        >
          {{ refreshing ? '刷新中…' : '↻ 刷新详情' }}
        </button>
        <RouterLink to="/instances" class="cp-btn cp-btn-sm">
          ← 返回服务器列表
        </RouterLink>
      </div>
    </header>

    <ErrorBanner
      :error="localError"
      :allow-retry="Boolean(localError?.retryable)"
      @retry="loadAll(true)"
      @dismiss="localError = null"
    />

    <div
      v-if="notice"
      class="cp-notice-box cp-notice-success"
      role="status"
      aria-live="polite"
      data-testid="detail-notice"
    >
      {{ notice }}
    </div>

    <div v-if="loading" class="cp-card cp-loading-box" role="status">
      正在加载实例详情、连接信息与策略状态…
    </div>

    <template v-else-if="instance">
      <!-- Status & Locks Summary + Active Countdown / Breaker Alert -->
      <section class="cp-card" aria-label="状态与安全锁摘要">
        <div class="cp-chip-list">
          <span :class="instanceStateMeta(instance.state).badgeClass" data-testid="detail-state-badge">
            {{ instanceStateMeta(instance.state).label }}
          </span>
          <span class="cp-badge">
            {{ instance.platform === 'windows' ? 'Windows' : 'Linux' }} · {{ instance.account_alias }} · {{ instance.region }} / {{ instance.availability_zone }}
          </span>
          <span
            class="cp-badge"
            :class="instance.protection_locked ? 'cp-badge-primary' : 'cp-badge-warning'"
            data-testid="detail-protection-badge"
          >
            销毁保护锁：{{ instance.protection_locked ? '已锁定（禁止销毁）' : '已解除' }}
          </span>
          <span
            v-if="!instance.monitored"
            class="cp-badge cp-badge-warning"
            data-testid="detail-unmonitored-badge"
          >
            已移除监控（AWS 实例仍在运行）
          </span>
          <span
            v-for="lock in instance.active_lock_types"
            :key="lock"
            :class="lockTypeMeta(lock).badgeClass"
          >
            {{ lockTypeMeta(lock).label }}
          </span>
        </div>

        <!-- Active Breaker Alert -->
        <div
          v-for="brk in instanceBreakers"
          :key="brk.id"
          class="cp-notice-box cp-notice-danger"
          style="margin-top: 10px;"
          role="alert"
          data-testid="detail-breaker-banner"
        >
          <strong>流量熔断锁生效中（{{ brk.status }}）：</strong> {{ brk.reason }}
          · 周期 {{ brk.period }} · 已用 {{ formatBytes(brk.evidence_used_bytes) }} / 阈值 {{ formatBytes(brk.evidence_threshold_bytes) }}
          <RouterLink to="/traffic/breakers" style="margin-left: 8px; font-weight: 600;">
            前往熔断锁管理 →
          </RouterLink>
        </div>

        <!-- Active Countdown Alert -->
        <div
          v-for="cd in activeCountdowns"
          :key="cd.id"
          class="cp-notice-box cp-notice-danger"
          style="margin-top: 10px;"
          role="alert"
          data-testid="detail-countdown-banner"
        >
          <div class="cp-compute-header">
            <div>
              <strong>待销毁倒计时预警（{{ countdownStatusMeta(cd.status).label }}）：</strong>
              预计执行时间 {{ formatUtcDateTime(cd.execute_after) }} · 触发路径：{{ cd.trigger_path }} · 版本 v{{ cd.version }}
            </div>
            <div class="cp-row-actions">
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :disabled="isReadonly"
                data-testid="extend-countdown-btn"
                @click="openExtendCountdown(cd)"
              >
                延后倒计时
              </button>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-warning"
                :disabled="isReadonly"
                data-testid="cancel-countdown-btn"
                @click="handleCancelCountdown(cd)"
              >
                取消待销毁
              </button>
            </div>
          </div>
        </div>
      </section>

      <!-- Single-Instance Operations & Strictly Separated Unmonitor vs Destroy -->
      <section class="cp-card cp-form-stack" aria-label="实例生命周期操作区">
        <div class="cp-compute-header">
          <div>
            <strong>实例运维动作</strong>
            <p class="cp-field-help">所有写操作受后端 RLS、保护锁与代次核验保护。</p>
          </div>
          <DisabledActionHint
            id="detail-actions-readonly-hint"
            :disabled="isReadonly"
            reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
          >
            <template #default="{ describedBy, disabled }">
              <div class="cp-row-actions" :aria-describedby="describedBy">
                <DisabledActionHint
                  id="detail-start-hint"
                  :disabled="startDisabled"
                  :reason-code="isReadonly ? 'READONLY_OR_INSUFFICIENT_SCOPE' : 'TRAFFIC_BREAKER_LOCKED'"
                >
                  <template #default="{ describedBy: startDesc, disabled: startDis }">
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-primary"
                      :disabled="startDis || instance.state === 'running'"
                      :aria-describedby="startDesc"
                      data-testid="detail-start-btn"
                      @click="runAction('start')"
                    >
                      开机
                    </button>
                  </template>
                </DisabledActionHint>

                <button
                  type="button"
                  class="cp-btn cp-btn-sm"
                  :disabled="disabled || instance.state === 'stopped'"
                  data-testid="detail-stop-btn"
                  @click="runAction('stop')"
                >
                  关机
                </button>

                <button
                  type="button"
                  class="cp-btn cp-btn-sm"
                  :disabled="disabled"
                  data-testid="detail-reboot-btn"
                  @click="runAction('reboot')"
                >
                  RebootInstance 重启
                </button>

                <button
                  type="button"
                  class="cp-btn cp-btn-sm"
                  :disabled="disabled"
                  @click="runAction('refresh')"
                >
                  云端刷新
                </button>

                <DisabledActionHint
                  id="detail-rotate-hint"
                  :disabled="rotateIpDisabled"
                  :reason-code="isReadonly ? 'READONLY_OR_INSUFFICIENT_SCOPE' : 'STATIC_IP_OR_IPV6_ONLY'"
                >
                  <template #default="{ describedBy: rotDesc, disabled: rotDis }">
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :disabled="rotDis"
                      :aria-describedby="rotDesc"
                      data-testid="detail-rotate-ip-btn"
                      @click="runAction('rotate_ip')"
                    >
                      更换公网 IP
                    </button>
                  </template>
                </DisabledActionHint>

                <button
                  type="button"
                  class="cp-btn cp-btn-sm"
                  :disabled="disabled"
                  data-testid="detail-snapshot-btn"
                  @click="snapModalOpen = true"
                >
                  创建快照
                </button>

                <button
                  type="button"
                  class="cp-btn cp-btn-sm"
                  :disabled="disabled"
                  @click="policyModalOpen = true"
                >
                  应用流量策略
                </button>

                <button
                  type="button"
                  class="cp-btn cp-btn-sm"
                  :disabled="disabled"
                  data-testid="detail-edit-meta-btn"
                  @click="editMetaOpen = true"
                >
                  编辑别名与标签
                </button>

                <button
                  v-if="!instance.monitored"
                  type="button"
                  class="cp-btn cp-btn-sm cp-btn-primary"
                  :disabled="disabled"
                  data-testid="detail-remonitor-btn"
                  @click="runAction('re_monitor')"
                >
                  重新纳管监控
                </button>
              </div>
            </template>
          </DisabledActionHint>
        </div>

        <!-- Protection & Auto-destroy toggle row -->
        <div class="cp-danger-divider">
          <div class="cp-row-actions">
            <span>销毁保护锁：<strong>{{ instance.protection_locked ? '已开启' : '已解除' }}</strong></span>
            <button
              v-if="instance.protection_locked"
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="isReadonly"
              data-testid="unlock-protection-btn"
              @click="requestUnlockProtection"
            >
              解除销毁保护锁（需重认证）
            </button>
            <button
              v-else
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="isReadonly"
              data-testid="lock-protection-btn"
              @click="updateProtectionDirect({ protection_locked: true })"
            >
              重新开启销毁保护锁
            </button>
          </div>
          <div class="cp-row-actions">
            <span>自动销毁授权：<strong>{{ instance.auto_destroy_authorized ? '已授权' : '未授权' }}</strong></span>
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="isReadonly"
              data-testid="toggle-auto-destroy-btn"
              @click="requestToggleAutoDestroy(!instance.auto_destroy_authorized)"
            >
              {{ instance.auto_destroy_authorized ? '撤销自动销毁授权' : '授权自动销毁（需重认证）' }}
            </button>
          </div>
        </div>

        <!-- Strictly separated Unmonitor Zone vs Destroy Zone -->
        <div class="cp-grid-2">
          <div class="cp-unmonitor-zone" data-testid="unmonitor-zone">
            <strong>仅移除监控（unmonitor）— 非破坏性操作</strong>
            <p class="cp-field-help" style="color: inherit;">
              仅移除面板纳管与自动化策略，保留历史用量与账本；<strong>AWS 云端实例仍将继续运行并产生云端费用！</strong>
            </p>
            <div>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-warning"
                :disabled="isReadonly || !instance.monitored"
                data-testid="detail-unmonitor-btn"
                @click="runAction('remove_monitoring')"
              >
                仅移除监控 (unmonitor)
              </button>
            </div>
          </div>

          <div class="cp-destroy-zone" data-testid="destroy-zone">
            <strong>永久销毁 AWS 云端实例（destroy）— 高危不可逆</strong>
            <p class="cp-field-help" style="color: inherit;">
              将调用 AWS DeleteInstance 永久销毁云端主机，必须解除保护锁并完成 5 分钟安全重认证与单次确认凭证。
            </p>
            <div>
              <DisabledActionHint
                id="detail-destroy-hint"
                :disabled="isReadonly || instance.protection_locked || !allowDestroy"
                :reason-code="isReadonly ? 'READONLY_OR_INSUFFICIENT_SCOPE' : 'PROTECTION_LOCKED'"
              >
                <template #default="{ describedBy, disabled }">
                  <button
                    type="button"
                    class="cp-btn cp-btn-sm cp-btn-danger"
                    :disabled="disabled"
                    :aria-describedby="describedBy"
                    data-testid="detail-destroy-btn"
                    @click="runAction('destroy')"
                  >
                    永久销毁 AWS 云端实例 (destroy)
                  </button>
                </template>
              </DisabledActionHint>
            </div>
          </div>
        </div>
      </section>

      <!-- Tabs Navigation -->
      <nav class="cp-tabs" aria-label="实例详情分组标签">
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: activeTab === 'overview' }"
          data-testid="tab-overview"
          @click="activeTab = 'overview'"
        >
          硬件、网络与 IP 历史
        </button>
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: activeTab === 'console' }"
          data-testid="tab-console"
          @click="activeTab = 'console'"
        >
          连接控制台 (SSH / RDP)
        </button>
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: activeTab === 'firewall' }"
          data-testid="tab-firewall"
          @click="activeTab = 'firewall'"
        >
          防火墙配置
        </button>
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: activeTab === 'storage' }"
          data-testid="tab-storage"
          @click="activeTab = 'storage'"
        >
          快照与磁盘 ({{ instanceSnapshots.length }} / {{ instanceDisks.length }})
        </button>
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: activeTab === 'traffic_dns' }"
          data-testid="tab-traffic-dns"
          @click="activeTab = 'traffic_dns'"
        >
          流量、倒计时与 DNS 绑定
        </button>
      </nav>

      <!-- Tab 1: Overview, Hardware, Network, IP History, Recent Jobs -->
      <section v-if="activeTab === 'overview'" class="cp-form-stack" data-testid="panel-overview">
        <div class="cp-grid-2">
          <div class="cp-card">
            <h2 style="margin: 0 0 10px; font-size: 16px;">硬件与归属信息</h2>
            <dl class="cp-kv-list">
              <div class="cp-kv-item"><dt>规格套餐</dt><dd>{{ instance.bundle_id }} ({{ instance.cpu_count }} vCPU / {{ instance.ram_size_gb }} GiB / {{ instance.disk_size_gb }} GB)</dd></div>
              <div class="cp-kv-item"><dt>镜像蓝图</dt><dd>{{ instance.blueprint_id }}</dd></div>
              <div class="cp-kv-item"><dt>归属用户 (Owner)</dt><dd>{{ instance.owner_username || instance.owner_user_id }}</dd></div>
              <div class="cp-kv-item"><dt>绑定 SSH 密钥</dt><dd>{{ instance.ssh_key_name || '—' }}</dd></div>
              <div class="cp-kv-item"><dt>云端创建时间</dt><dd>{{ formatUtcDateTime(instance.created_at_cloud) }}</dd></div>
              <div class="cp-kv-item"><dt>到期时间</dt><dd>{{ formatUtcDateTime(instance.expires_at) }}</dd></div>
              <div class="cp-kv-item"><dt>最近同步</dt><dd>{{ formatUtcDateTime(instance.last_synced_at) }}</dd></div>
              <div class="cp-kv-item"><dt>标签</dt><dd>{{ formatTagsInput(instance.tags) || '无标签' }}</dd></div>
            </dl>
          </div>

          <div class="cp-card">
            <h2 style="margin: 0 0 10px; font-size: 16px;">网络与地址信息</h2>
            <dl class="cp-kv-list">
              <div class="cp-kv-item"><dt>协议栈类型</dt><dd>{{ instance.ip_address_type }}</dd></div>
              <div class="cp-kv-item">
                <dt>公网 IPv4</dt>
                <dd>
                  <code>{{ instance.public_ipv4 || '无' }}</code>
                  <span v-if="instance.is_static_ip" class="cp-badge cp-badge-primary" style="margin-left: 6px;">静态 IPv4</span>
                </dd>
              </div>
              <div class="cp-kv-item"><dt>内网 IPv4</dt><dd><code>{{ instance.private_ipv4 || '—' }}</code></dd></div>
              <div class="cp-kv-item"><dt>IPv6 地址</dt><dd>{{ instance.ipv6_addresses?.join(', ') || '无' }}</dd></div>
              <div class="cp-kv-item"><dt>静态 IP ID</dt><dd>{{ instance.static_ip_id || '未绑定静态 IP' }}</dd></div>
              <div class="cp-kv-item"><dt>DNS 绑定数</dt><dd>{{ instance.dns_binding_ids?.length || 0 }}</dd></div>
            </dl>
          </div>
        </div>

        <div class="cp-card">
          <h2 style="margin: 0 0 10px; font-size: 16px;">换 IP 历史记录</h2>
          <div v-if="ipHistory.length === 0" class="cp-empty-state">暂无换 IP 历史记录。</div>
          <div v-else class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>旧 IPv4</th>
                  <th>新 IPv4</th>
                  <th>结果</th>
                  <th>DNS 同步状态</th>
                  <th>原因</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="h in ipHistory" :key="h.id">
                  <td>{{ formatUtcDateTime(h.started_at) }}</td>
                  <td><code>{{ h.old_ipv4 || '—' }}</code></td>
                  <td><code>{{ h.new_ipv4 || '—' }}</code></td>
                  <td>{{ h.result }}</td>
                  <td>{{ h.dns_sync_status || '—' }}</td>
                  <td>{{ h.reason || '—' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="cp-card">
          <h2 style="margin: 0 0 10px; font-size: 16px;">最近异步任务</h2>
          <div v-if="instance.recent_jobs.length === 0" class="cp-empty-state">暂无任务记录。</div>
          <div v-else class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>任务 ID</th>
                  <th>类型</th>
                  <th>状态</th>
                  <th>尝试次数</th>
                  <th>更新时间</th>
                  <th>错误说明</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="j in instance.recent_jobs" :key="j.id">
                  <td><code>{{ j.id }}</code></td>
                  <td>{{ j.job_type }}</td>
                  <td><span :class="jobStatusMeta(j.status).badgeClass">{{ jobStatusMeta(j.status).label }}</span></td>
                  <td>{{ j.attempt_count }} / {{ j.max_attempts }}</td>
                  <td>{{ formatUtcDateTime(j.updated_at) }}</td>
                  <td>{{ j.error_message || '—' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- Tab 2: Console / SSH / Windows RDP -->
      <section v-if="activeTab === 'console'" class="cp-card cp-form-stack" data-testid="panel-console">
        <h2 style="margin: 0; font-size: 16px;">连接控制台（SSH / Windows RDP）</h2>

        <DisabledActionHint
          v-if="isReadonly"
          id="console-readonly-hint"
          :disabled="true"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy }">
            <div class="cp-notice-box cp-notice-warning" :aria-describedby="describedBy" data-testid="console-readonly-blocked">
              只读用户（readonly）禁止访问 SSH 连接命令及 Windows RDP 凭据解密接口。
            </div>
          </template>
        </DisabledActionHint>

        <template v-else-if="accessDetails">
          <div v-if="accessDetails.platform === 'linux'" class="cp-form-stack">
            <div class="cp-field-group">
              <label>Linux SSH 连接命令（用户名：{{ accessDetails.username }}）</label>
              <pre class="cp-code-box" data-testid="ssh-command-box">{{ accessDetails.ssh_command || `ssh ${accessDetails.username}@${instance.public_ipv4}` }}</pre>
            </div>
            <div>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-primary"
                @click="copyToClipboard(accessDetails.ssh_command || `ssh ${accessDetails.username}@${instance.public_ipv4}`, 'SSH 命令')"
              >
                复制 SSH 命令
              </button>
            </div>
          </div>

          <div v-else class="cp-form-stack" data-testid="windows-rdp-panel">
            <div class="cp-notice-box cp-notice-primary">
              RDP 地址：<code>{{ accessDetails.rdp_host || instance.public_ipv4 }}:{{ accessDetails.rdp_port || 3389 }}</code>
              · 用户名：<strong>{{ accessDetails.username }}</strong>
              · 密码状态：<strong>{{ accessDetails.password_status || 'unknown' }}</strong>
            </div>

            <div v-if="accessDetails.encrypted_password_data" class="cp-field-group">
              <label>加密 passwordData（仅密文传输）</label>
              <pre class="cp-code-box">{{ accessDetails.encrypted_password_data }}</pre>
            </div>

            <div v-if="accessDetails.decrypt_instructions" class="cp-notice-box">
              <strong>本地解密指引：</strong> {{ accessDetails.decrypt_instructions }}
            </div>

            <div class="cp-row-actions">
              <button
                type="button"
                class="cp-btn cp-btn-primary"
                data-testid="reveal-rdp-btn"
                @click="handleRevealRdp"
              >
                受控获取明文 RDP 密码（需重认证 + 确认令牌）
              </button>
            </div>

            <div v-if="revealedRdp" class="cp-notice-box cp-notice-warning" data-testid="revealed-rdp-box">
              <div><strong>一次性明文 RDP 密码（Cache-Control: no-store，不写入日志）：</strong></div>
              <pre class="cp-code-box" style="margin-top: 6px;">{{ revealedRdp.plaintext_password }}</pre>
              <div class="cp-field-help" style="margin-top: 4px;">
                获取时间：{{ formatUtcDateTime(revealedRdp.retrieved_at) }} · 实例代次：{{ revealedRdp.instance_generation }}
              </div>
            </div>
          </div>
        </template>
      </section>

      <!-- Tab 3: Firewall -->
      <section v-if="activeTab === 'firewall'" class="cp-card cp-form-stack" data-testid="panel-firewall">
        <div class="cp-compute-header">
          <div>
            <h2 style="margin: 0; font-size: 16px;">防火墙规则配置与云端回读校验</h2>
            <p v-if="firewallState" class="cp-field-help">
              当前版本 v{{ firewallState.version ?? 1 }} · 最近云端校验：{{ formatUtcDateTime(firewallState.verified_at) }}
            </p>
          </div>
          <div class="cp-row-actions">
            <select v-model="selectedFwTemplateId" class="cp-select" style="width: auto; min-width: 180px;" aria-label="选择防火墙模板" :disabled="isReadonly">
              <option value="">选择模板套用…</option>
              <option v-for="fw in firewallTemplates" :key="fw.id" :value="fw.id">
                {{ fw.name }} ({{ fw.rules.length }} 条)
              </option>
            </select>
            <button type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly || !selectedFwTemplateId" @click="applyFirewallTemplate">
              应用模板
            </button>
          </div>
        </div>

        <label class="cp-check-label">
          <input v-model="preserveUnselected" type="checkbox" :disabled="isReadonly" />
          <span>保留未选中的现有规则（preserve_unselected）</span>
        </label>

        <div class="cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr>
                <th>协议</th>
                <th>端口范围（-1 表示全部）</th>
                <th>IPv4 CIDR</th>
                <th>IPv6 CIDR</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(rule, idx) in editableRules" :key="idx">
                <td>{{ rule.protocol.toUpperCase() }}</td>
                <td>{{ rule.from_port }} ~ {{ rule.to_port }}</td>
                <td><code>{{ rule.cidrs.join(', ') || '—' }}</code></td>
                <td><code>{{ rule.ipv6_cidrs?.join(', ') || '—' }}</code></td>
                <td>
                  <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="isReadonly" @click="removeFirewallRule(idx)">
                    移除
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div v-if="!isReadonly" class="cp-grid-4" style="align-items: end;">
          <div class="cp-field-group">
            <label for="fw-proto">协议</label>
            <select id="fw-proto" v-model="newRule.protocol" class="cp-select">
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="icmp">ICMP</option>
              <option value="icmpv6">ICMPv6</option>
              <option value="all">ALL</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="fw-from-port">起始 / 结束端口</label>
            <div style="display: flex; gap: 6px;">
              <input id="fw-from-port" v-model.number="newRule.from_port" type="number" class="cp-input" min="-1" max="65535" />
              <input v-model.number="newRule.to_port" type="number" class="cp-input" min="-1" max="65535" aria-label="结束端口" />
            </div>
          </div>
          <div class="cp-field-group">
            <label for="fw-cidrs">IPv4 CIDR（逗号分隔）</label>
            <input id="fw-cidrs" v-model="newRule.cidrs" type="text" class="cp-input" placeholder="0.0.0.0/0" />
          </div>
          <div class="cp-field-group">
            <label for="fw-v6-cidrs">IPv6 CIDR（可选）</label>
            <div style="display: flex; gap: 6px;">
              <input id="fw-v6-cidrs" v-model="newRule.ipv6_cidrs" type="text" class="cp-input" placeholder="::/0" />
              <button type="button" class="cp-btn" @click="addFirewallRule">添加</button>
            </div>
          </div>
        </div>

        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button
            type="button"
            class="cp-btn cp-btn-primary"
            :disabled="isReadonly || firewallBusy"
            data-testid="save-firewall-btn"
            @click="saveFirewall"
          >
            {{ firewallBusy ? '提交校验中…' : '保存防火墙并回读校验' }}
          </button>
        </div>
      </section>

      <!-- Tab 4: Snapshots & Disks -->
      <section v-if="activeTab === 'storage'" class="cp-form-stack" data-testid="panel-storage">
        <div class="cp-card">
          <div class="cp-compute-header" style="margin-bottom: 10px;">
            <h2 style="margin: 0; font-size: 16px;">关联快照</h2>
            <div class="cp-row-actions">
              <button type="button" class="cp-btn cp-btn-sm cp-btn-primary" :disabled="isReadonly" @click="snapModalOpen = true">
                ＋ 创建手动快照
              </button>
              <RouterLink to="/snapshots" class="cp-btn cp-btn-sm">前往快照与定时策略</RouterLink>
            </div>
          </div>
          <div v-if="instanceSnapshots.length === 0" class="cp-empty-state">该实例暂无关联快照。</div>
          <div v-else class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr><th>快照名称</th><th>容量</th><th>状态</th><th>创建时间</th></tr>
              </thead>
              <tbody>
                <tr v-for="s in instanceSnapshots" :key="s.id">
                  <td>{{ s.name }}</td>
                  <td>{{ s.size_gb }} GB</td>
                  <td><span :class="snapshotStateMeta(s.state).badgeClass">{{ snapshotStateMeta(s.state).label }}</span></td>
                  <td>{{ formatUtcDateTime(s.created_at) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="cp-card">
          <div class="cp-compute-header" style="margin-bottom: 10px;">
            <h2 style="margin: 0; font-size: 16px;">关联磁盘</h2>
            <RouterLink to="/disks" class="cp-btn cp-btn-sm">前往磁盘管理</RouterLink>
          </div>
          <div v-if="instanceDisks.length === 0" class="cp-empty-state">暂无挂载磁盘记录。</div>
          <div v-else class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr><th>磁盘名称</th><th>类型</th><th>容量</th><th>状态</th></tr>
              </thead>
              <tbody>
                <tr v-for="d in instanceDisks" :key="d.id">
                  <td>{{ d.name }}</td>
                  <td>{{ d.is_system_disk ? '系统盘' : '附加数据盘' }}</td>
                  <td>{{ d.size_gb }} GB</td>
                  <td>{{ d.state }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- Tab 5: Traffic, Countdowns & DNS Bindings -->
      <section v-if="activeTab === 'traffic_dns'" class="cp-form-stack" data-testid="panel-traffic-dns">
        <div class="cp-card">
          <div class="cp-compute-header" style="margin-bottom: 10px;">
            <h2 style="margin: 0; font-size: 16px;">实例流量摘要</h2>
            <div class="cp-row-actions">
              <button type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly" @click="handleRefreshTraffic">
                ↻ 刷新流量采集
              </button>
              <RouterLink to="/traffic" class="cp-btn cp-btn-sm">前往流量总览</RouterLink>
            </div>
          </div>
          <div v-if="trafficSummary" class="cp-kv-list">
            <div class="cp-kv-item"><dt>总流量（In + Out）</dt><dd>{{ formatBytes(trafficSummary.total_bytes) }} (入 {{ formatBytes(trafficSummary.network_in_bytes) }} / 出 {{ formatBytes(trafficSummary.network_out_bytes) }})</dd></div>
            <div class="cp-kv-item"><dt>配额与剩余</dt><dd>{{ formatBytes(trafficSummary.quota_bytes) }} / 剩余 {{ formatBytes(trafficSummary.remaining_bytes) }}</dd></div>
            <div class="cp-kv-item"><dt>完整性 / 口径来源</dt><dd>{{ trafficSummary.completeness }} / {{ trafficSummary.quota_source }}{{ trafficSummary.stale ? '（数据已过期）' : '' }}</dd></div>
            <div class="cp-kv-item"><dt>上次采集 / 下次采集</dt><dd>{{ formatUtcDateTime(trafficSummary.last_collected_at) }} → {{ formatUtcDateTime(trafficSummary.next_collection_at) }}</dd></div>
          </div>
          <div v-else class="cp-empty-state">暂未采集到该实例流量统计。</div>
        </div>

        <div class="cp-card">
          <h2 style="margin: 0 0 10px; font-size: 16px;">待销毁倒计时记录</h2>
          <div v-if="instanceCountdowns.length === 0" class="cp-empty-state">无待销毁倒计时。</div>
          <div v-else class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr><th>ID</th><th>触发路径</th><th>状态</th><th>预计执行时间</th><th>操作</th></tr>
              </thead>
              <tbody>
                <tr v-for="cd in instanceCountdowns" :key="cd.id">
                  <td><code>{{ cd.id }}</code></td>
                  <td>{{ cd.trigger_path }}</td>
                  <td><span :class="countdownStatusMeta(cd.status).badgeClass">{{ countdownStatusMeta(cd.status).label }}</span></td>
                  <td>{{ formatUtcDateTime(cd.execute_after) }}</td>
                  <td>
                    <div v-if="countdownStatusMeta(cd.status).active" class="cp-row-actions">
                      <button type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly" @click="openExtendCountdown(cd)">延后</button>
                      <button type="button" class="cp-btn cp-btn-sm cp-btn-warning" :disabled="isReadonly" @click="handleCancelCountdown(cd)">取消</button>
                    </div>
                    <span v-else>—</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="cp-card">
          <div class="cp-compute-header" style="margin-bottom: 10px;">
            <h2 style="margin: 0; font-size: 16px;">关联 DNS / DDNS 绑定</h2>
            <RouterLink to="/dns/bindings" class="cp-btn cp-btn-sm">前往 DNS 绑定中心</RouterLink>
          </div>
          <div v-if="instanceDnsBindings.length === 0" class="cp-empty-state">暂未绑定 DDNS 域名记录。</div>
          <div v-else class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr><th>FQDN</th><th>记录模式</th><th>A / AAAA 状态</th><th>同步状态</th><th>最近同步</th></tr>
              </thead>
              <tbody>
                <tr v-for="dns in instanceDnsBindings" :key="dns.id">
                  <td><RouterLink :to="`/dns/bindings/${dns.id}`">{{ dns.fqdn }}</RouterLink></td>
                  <td>{{ dns.record_mode }}</td>
                  <td>A: {{ dns.a_status || '—' }} / AAAA: {{ dns.aaaa_status || '—' }}</td>
                  <td>{{ dns.sync_status }}</td>
                  <td>{{ formatUtcDateTime(dns.last_synced_at) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </template>

    <!-- Edit Metadata Modal -->
    <ComputeModal :open="editMetaOpen" title="编辑实例别名与标签" @close="editMetaOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleSaveMeta">
        <div class="cp-field-group">
          <label for="meta-alias">面板别名</label>
          <input id="meta-alias" v-model="editMetaForm.alias" type="text" class="cp-input" required />
        </div>
        <div class="cp-field-group">
          <label for="meta-tags">标签（key=value 逗号分隔）</label>
          <input id="meta-tags" v-model="editMetaForm.tagsInput" type="text" class="cp-input" />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="editMetaOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="metaBusy">
            {{ metaBusy ? '保存中…' : '保存更改' }}
          </button>
        </div>
      </form>
    </ComputeModal>

    <!-- Quick Snapshot Modal -->
    <ComputeModal :open="snapModalOpen" title="创建实例手动快照" @close="snapModalOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleCreateSnapshot">
        <div class="cp-field-group">
          <label for="quick-snap-name">快照名称</label>
          <input id="quick-snap-name" v-model="snapName" type="text" class="cp-input" required placeholder="例如 pre-upgrade-snap" />
        </div>
        <p class="cp-field-help">快照产生独立云端存储费用，可在「快照与定时策略」页面恢复或清理。</p>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="snapModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="snapBusy">创建快照</button>
        </div>
      </form>
    </ComputeModal>

    <!-- Apply Policy Modal -->
    <ComputeModal :open="policyModalOpen" title="为实例应用流量策略" @close="policyModalOpen = false">
      <form class="cp-form-stack" @submit.prevent="policyModalOpen = false; runAction('apply_policy', { policy_id: selectedPolicyId })">
        <div class="cp-field-group">
          <label for="detail-policy-select">选择流量规则</label>
          <select id="detail-policy-select" v-model="selectedPolicyId" class="cp-select" required>
            <option value="" disabled>请选择…</option>
            <option v-for="r in trafficRules" :key="r.id" :value="r.id">
              {{ r.scope_type }} · {{ r.action_mode }} ({{ r.id }})
            </option>
          </select>
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="policyModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="!selectedPolicyId">确认应用</button>
        </div>
      </form>
    </ComputeModal>

    <!-- Extend Countdown Modal -->
    <ComputeModal :open="extendModalOpen" title="延后待销毁倒计时" @close="extendModalOpen = false">
      <form class="cp-form-stack" @submit.prevent="submitExtendCountdown">
        <div class="cp-field-group">
          <label for="extend-mins">延后分钟数</label>
          <input id="extend-mins" v-model.number="extendMinutes" type="number" min="5" max="10080" class="cp-input" required />
        </div>
        <div class="cp-field-group">
          <label for="extend-reason">延后说明（写入审计日志）</label>
          <input id="extend-reason" v-model="extendReason" type="text" class="cp-input" placeholder="例如 正在备份业务数据" />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="extendModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="extendBusy">确认延后</button>
        </div>
      </form>
    </ComputeModal>

    <!-- ConfirmDangerModal for Unmonitor / Destroy / Protection Unlock / Auto-Destroy -->
    <ConfirmDangerModal
      v-if="instance"
      :open="dangerOpen"
      :mode="dangerMode"
      :title="
        dangerActionKind === 'remove_monitoring'
          ? '仅移除监控（保留 AWS 云端实例）'
          : dangerActionKind === 'destroy'
            ? '永久销毁 AWS 云端实例（不可逆操作）'
            : dangerActionKind === 'unlock_protection'
              ? '解除实例销毁保护锁'
              : '授权实例允许自动销毁'
      "
      :resource-name="instance.alias"
      :resource-arn="instance.cloud_arn"
      :generation="instance.generation"
      :protection-locked="dangerActionKind === 'destroy' ? instance.protection_locked : false"
      :allow-destroy="dangerActionKind === 'destroy' ? allowDestroy : true"
      :impact-summary="
        dangerActionKind === 'unlock_protection'
          ? '解除保护锁后，实例将允许通过手动或自动化策略执行云端销毁。'
          : dangerActionKind === 'enable_auto_destroy'
            ? '授权自动销毁后，当实例触发流量或到期自动销毁策略时将被执行 DeleteInstance。'
            : undefined
      "
      :billing-notice="
        dangerActionKind === 'destroy'
          ? '销毁云端实例后将停止实例小时/月费，但未清理的静态 IPv4、附加磁盘或前置快照仍将持续产生 AWS 费用。'
          : undefined
      "
      :require-confirm-text="dangerActionKind === 'destroy'"
      :expected-confirm-text="instance.alias"
      :loading="dangerBusy"
      @close="dangerOpen = false"
      @request-reauth="auth.openReauthModal('完成安全重认证以执行高危操作')"
      @confirm="handleConfirmDanger"
    />
  </div>
</template>

