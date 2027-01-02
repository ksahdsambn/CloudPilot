<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import TrafficTrendChart from '@/charts/TrafficTrendChart.vue'
import CpIcon from '@/components/CpIcon.vue'
import { announceStatus, subscribeSseEvents, useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import TrafficSubnav from '../components/TrafficSubnav.vue'
import { trafficApi } from '../api'
import {
  BUCKET_STATUS_META,
  COMPLETENESS_META,
  QUOTA_SOURCE_META,
  currentUtcMonth,
  formatBpsPercent,
  formatBytesBinary,
  formatBytesDecimal,
  formatHalfOpenBucketRange,
  formatUtcDateTime,
  getRegionalAllowanceInfo,
  mapTrafficBucketsToTrendPoints,
  safeQuotaPercent,
} from '../helpers'
import '../traffic.css'

type PresetRange = 'this_month' | 'last_24h' | 'last_30d' | 'custom'
type Granularity = '300s' | 'hourly' | 'daily'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)
const isReadonly = computed(() => auth.isReadonly.value)

const loading = ref(true)
const detailLoading = ref(false)
const detailError = ref<string | null>(null)
const refreshing = ref(false)
const exporting = ref(false)
const localError = ref<ApiError | null>(null)
const actionFeedback = ref<string | null>(null)
const updatedAt = ref<string | null>(null)

// 3-level ledger state
const overview = ref<ApiSchemas['OverviewResponse'] | null>(null)
const pools = ref<ApiSchemas['SharedTrafficPool'][]>([])
const users = ref<ApiSchemas['UserProfile'][]>([])
const selectedUserId = ref<string>('me')
const periodInput = ref<string>(currentUtcMonth())
const userSummary = ref<ApiSchemas['UserTrafficSummary'] | null>(null)

const instances = ref<ApiSchemas['InstanceSummary'][]>([])
const selectedInstanceId = ref<string>('')
const preset = ref<PresetRange>('this_month')
const granularity = ref<Granularity>('hourly')
const showForecast = ref<boolean>(true)
const showBucketDetails = ref<boolean>(true)
const customStart = ref<string>('')
const customEnd = ref<string>('')

const instanceSummary = ref<ApiSchemas['InstanceTrafficSummary'] | null>(null)
const buckets = ref<ApiSchemas['TrafficBucket'][]>([])
const activeBreakersCount = ref(0)
const activeCountdownsCount = ref(0)

let overviewSeq = 0
let userSummarySeq = 0
let instanceTrafficSeq = 0
let unsubscribeSse: (() => void) | null = null

const selectedInstance = computed(
  () => instances.value.find((i) => i.id === selectedInstanceId.value) ?? null,
)

const instanceQuotaPct = computed(() => {
  const s = instanceSummary.value
  if (!s) return null
  if (typeof s.utilization_basis_points === 'number' && s.quota_bytes && s.quota_bytes > 0) {
    const pct = Math.max(0, s.utilization_basis_points / 100)
    return {
      percentText: formatBpsPercent(s.utilization_basis_points),
      barWidth: Math.min(100, pct),
      isExceeded: s.total_bytes > s.quota_bytes,
    }
  }
  return safeQuotaPercent(s.total_bytes, s.quota_bytes)
})

const userQuotaPct = computed(() => {
  const u = userSummary.value
  if (!u) return null
  return safeQuotaPercent(u.total_bytes, u.budget_bytes)
})

const overviewQuotaPct = computed(() => {
  const t = overview.value?.traffic_summary
  if (!t) return null
  return safeQuotaPercent(t.total_used_bytes, t.total_quota_bytes)
})

const hasStaleOrGapWarning = computed(() => {
  const s = instanceSummary.value
  if (!s) return false
  return s.stale || (s.gap_count ?? 0) > 0 || s.completeness !== 'complete'
})

const chartPoints = computed(() =>
  mapTrafficBucketsToTrendPoints(buckets.value, {
    includeForecast: showForecast.value,
    forecastSteps: 4,
  }),
)

const sortedBuckets = computed(() =>
  [...buckets.value].sort((a, b) => a.bucket_start.localeCompare(b.bucket_start)),
)

function buildTrafficQuery() {
  if (preset.value === 'custom') {
    return {
      preset: 'custom' as const,
      start: customStart.value ? new Date(customStart.value).toISOString() : undefined,
      end: customEnd.value ? new Date(customEnd.value).toISOString() : undefined,
    }
  }
  return { preset: preset.value }
}

async function loadOverviewData() {
  const reqId = ++overviewSeq
  loading.value = true
  localError.value = null
  try {
    const scope = isAdmin.value ? 'global' : 'personal'
    const [ovRes, instRes, meSumRes, breakerRes, countdownRes] = await Promise.all([
      trafficApi.getOverview(scope),
      trafficApi.listInstances({ limit: 100 }),
      trafficApi.getMyTrafficSummary(periodInput.value),
      trafficApi.listBreakerLocks({ limit: 100 }),
      trafficApi.listDestructionCountdowns({ limit: 100 }),
    ])

    if (reqId !== overviewSeq) return

    overview.value = ovRes
    instances.value = instRes.items
    if (selectedUserId.value === 'me' || !isAdmin.value) {
      userSummary.value = meSumRes
    }
    activeBreakersCount.value = breakerRes.items.filter(
      (b) => b.status !== 'clear' && b.status !== 'released',
    ).length
    activeCountdownsCount.value = countdownRes.items.filter((c) =>
      [
        'pending_pre_notice',
        'countdown_waiting',
        'pre_commit_verifying',
        'snapshotting_prereq',
        'committing',
        'deleting_cloud',
        'cleaning_up_dependents',
        'waiting_manual_verification',
        'unknown_outcome_reconciling',
      ].includes(c.status),
    ).length

    if (isAdmin.value) {
      const [poolRes, userRes] = await Promise.all([
        trafficApi.listSharedPools({ limit: 20, period: periodInput.value }),
        trafficApi.listUsers({ limit: 100 }),
      ])
      if (reqId !== overviewSeq) return
      pools.value = poolRes.items
      users.value = userRes.items
    } else {
      pools.value = []
      users.value = []
    }

    if (
      instRes.items.length > 0 &&
      (!selectedInstanceId.value || !instRes.items.some((i) => i.id === selectedInstanceId.value))
    ) {
      selectedInstanceId.value = instRes.items[0]!.id
    }
    updatedAt.value = new Date().toISOString()

    if (selectedInstanceId.value) {
      await loadInstanceTraffic()
    }
  } catch (err) {
    if (reqId !== overviewSeq) return
    if (err instanceof ApiError) localError.value = err
  } finally {
    if (reqId === overviewSeq) {
      loading.value = false
    }
  }
}

async function loadUserAndPoolMonth() {
  const reqId = ++userSummarySeq
  localError.value = null
  try {
    const userReq =
      selectedUserId.value === 'me' || !isAdmin.value
        ? trafficApi.getMyTrafficSummary(periodInput.value)
        : trafficApi.getUserTrafficSummary(selectedUserId.value, periodInput.value)

    const poolReq = isAdmin.value
      ? trafficApi.listSharedPools({ limit: 20, period: periodInput.value })
      : Promise.resolve(null)

    const [sumRes, poolRes] = await Promise.all([userReq, poolReq])
    if (reqId !== userSummarySeq) return
    userSummary.value = sumRes
    if (poolRes) {
      pools.value = poolRes.items
    }
  } catch (err) {
    if (reqId !== userSummarySeq) return
    if (err instanceof ApiError) localError.value = err
  }
}

async function loadInstanceTraffic() {
  if (!selectedInstanceId.value) {
    instanceSummary.value = null
    buckets.value = []
    detailError.value = null
    return
  }
  const reqId = ++instanceTrafficSeq
  detailLoading.value = true
  detailError.value = null
  localError.value = null
  try {
    const query = buildTrafficQuery()
    const [sumRes, bucketRes] = await Promise.all([
      trafficApi.getInstanceTraffic(selectedInstanceId.value, query),
      trafficApi.getInstanceTrafficBuckets(selectedInstanceId.value, {
        granularity: granularity.value,
        start: query.start,
        end: query.end,
        limit: 200,
        sort_by: 'bucket_start',
        sort_dir: 'asc',
      }),
    ])
    if (reqId !== instanceTrafficSeq) return
    instanceSummary.value = sumRes
    buckets.value = bucketRes.items
    updatedAt.value = sumRes.last_collected_at ?? new Date().toISOString()
  } catch (err) {
    if (reqId !== instanceTrafficSeq) return
    if (err instanceof ApiError) {
      localError.value = err
      detailError.value = err.message
    } else {
      detailError.value = '加载单实例流量趋势失败，请重试'
    }
  } finally {
    if (reqId === instanceTrafficSeq) {
      detailLoading.value = false
    }
  }
}

async function handleManualRefresh() {
  if (isReadonly.value || !selectedInstanceId.value || refreshing.value) return
  refreshing.value = true
  localError.value = null
  actionFeedback.value = null
  try {
    const res = await trafficApi.refreshInstanceTraffic(selectedInstanceId.value)
    actionFeedback.value =
      res.message || `已提交流量采集任务 (${res.job_id ?? res.status})，系统按 300s 桶去重写入`
    announceStatus(actionFeedback.value, 'polite')
    await loadInstanceTraffic()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    refreshing.value = false
  }
}

async function handleExport(format: 'csv' | 'json') {
  if (!selectedInstanceId.value || exporting.value) return
  exporting.value = true
  localError.value = null
  actionFeedback.value = null
  try {
    const query = buildTrafficQuery()
    const data = await trafficApi.exportInstanceTraffic(selectedInstanceId.value, {
      format,
      start: query.start,
      end: query.end,
    })
    const content =
      typeof data === 'string' ? data : JSON.stringify(data ?? buckets.value, null, 2)
    const mime = format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json;charset=utf-8'
    if (typeof URL.createObjectURL === 'function') {
      const blob = new Blob([content], { type: mime })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `traffic-${selectedInstanceId.value}-${periodInput.value}.${format}`
      a.click()
      URL.revokeObjectURL?.(url)
    }
    actionFeedback.value = `已导出实例 ${selectedInstanceId.value} 流量明细 (${format.toUpperCase()})`
    announceStatus(actionFeedback.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    exporting.value = false
  }
}

watch([selectedInstanceId, preset, granularity], () => {
  if (selectedInstanceId.value && preset.value !== 'custom') {
    void loadInstanceTraffic()
  }
})

watch([selectedUserId, periodInput], () => {
  void loadUserAndPoolMonth()
})

onMounted(() => {
  void loadOverviewData()
  unsubscribeSse = subscribeSseEvents((evt) => {
    if (
      evt.event_type === 'traffic.breaker_updated' ||
      evt.event_type === 'countdown.updated' ||
      evt.event_type === 'instance.updated'
    ) {
      void loadOverviewData()
    }
  })
})

onBeforeUnmount(() => {
  unsubscribeSse?.()
})
</script>

<template>
  <section class="cp-page cp-traffic-page" aria-label="流量总览与趋势">
    <PageHeader
      title="流量总览与趋势"
      subtitle="按 AWS 共享流量池、用户配额（UTC 月）与单实例时间桶三级账本统计控制用量与安全保护状态。"
      :show-search-link="true"
      :show-bell-link="true"
    >
      <template #badge>
        <DataFreshnessBadge :updated-at="updatedAt" label="最近同步" />
      </template>
      <template #actions>
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          :disabled="loading"
          :aria-busy="loading"
          data-testid="reload-traffic-btn"
          @click="loadOverviewData"
        >
          <CpIcon name="refresh" :size="15" />
          <span>{{ loading ? '同步中…' : '重新加载' }}</span>
        </button>
      </template>
      <template #below>
        <TrafficSubnav />
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" allow-retry @retry="loadOverviewData" @dismiss="localError = null" />

    <div
      v-if="actionFeedback"
      class="cp-notice-box cp-notice-success"
      role="status"
      aria-live="polite"
      data-testid="traffic-action-feedback"
    >
      {{ actionFeedback }}
    </div>

    <div class="cp-notice-box cp-notice-primary" data-testid="control-definition-banner">
      <strong>控制计量口径与计费差异说明（NET-01）：</strong>
      面板控制用量为同一统计区间所有网卡 <code>NetworkIn + NetworkOut</code> 字节之和（含可能不计费的同区/内网或免费额度流量），
      默认以此保守口径执行保护与熔断；该数值<strong>非 AWS 实时精确账单</strong>，按 1024 换算展示 <code>GiB / TiB</code>（附十进制对照），
      与服务商账单及共享池并发槽位余额分别展示。
    </div>

    <!-- Top 4 Summary Cards -->
    <div v-if="loading && !overview" class="cp-grid-4" aria-busy="true">
      <div v-for="idx in 4" :key="idx" class="cp-skeleton-card">
        <div class="cp-skeleton-line" style="width: 45%" />
        <div class="cp-skeleton-line" style="width: 70%; height: 28px" />
        <div class="cp-skeleton-line" style="width: 55%" />
      </div>
    </div>

    <div v-else class="cp-grid-4">
      <article class="cp-card cp-card-hero cp-metric-card" data-testid="summary-global-card">
        <div class="cp-metric-head">
          <span class="cp-metric-icon-box is-hero" aria-hidden="true">
            <CpIcon name="traffic" :size="20" />
          </span>
          <span class="cp-metric-label is-hero">
            {{ isAdmin ? '全局汇总控制用量' : '个人汇总控制用量' }}
          </span>
        </div>
        <strong class="cp-metric-value cp-num">
          {{ overview ? formatBytesBinary(overview.traffic_summary.total_used_bytes) : '—' }}
        </strong>
        <div class="cp-metric-meta is-hero cp-num">
          <span v-if="overview">
            十进制 {{ formatBytesDecimal(overview.traffic_summary.total_used_bytes) }} · 额度：{{
              overview.traffic_summary.total_quota_bytes !== null
                ? formatBytesBinary(overview.traffic_summary.total_quota_bytes)
                : '未固定 / 未知'
            }}
          </span>
          <span v-else>—</span>
        </div>
        <div
          v-if="overviewQuotaPct"
          class="cp-progress-track cp-progress-hero"
          role="progressbar"
          :aria-valuenow="Math.round(overviewQuotaPct.barWidth)"
          aria-valuemin="0"
          aria-valuemax="100"
          aria-label="总流量使用占比"
        >
          <div class="cp-progress-fill is-hero" :style="{ width: `${overviewQuotaPct.barWidth}%` }" />
        </div>
      </article>

      <article class="cp-card cp-metric-card" data-testid="summary-pools-card">
        <div class="cp-metric-head">
          <span class="cp-metric-icon-box is-mint" aria-hidden="true">
            <CpIcon name="globe" :size="20" />
          </span>
          <span class="cp-metric-label">
            {{ isAdmin ? 'AWS 共享流量池' : '归属用户月度账本' }}
          </span>
        </div>
        <strong class="cp-metric-value cp-num">
          {{
            isAdmin
              ? `${pools.length} 个活跃池`
              : userSummary
                ? formatBytesBinary(userSummary.total_bytes)
                : '—'
          }}
        </strong>
        <div class="cp-metric-meta">
          <RouterLink v-if="isAdmin" to="/traffic/pools" class="cp-inline-link">
            查看共享流量池账本 →
          </RouterLink>
          <span v-else class="cp-num">UTC 账期：{{ userSummary?.period ?? periodInput }}</span>
        </div>
      </article>

      <article class="cp-card cp-metric-card" data-testid="summary-breakers-card">
        <div class="cp-metric-head">
          <span class="cp-metric-icon-box is-amber" aria-hidden="true">
            <CpIcon name="lock" :size="20" />
          </span>
          <span class="cp-metric-label">活跃熔断锁</span>
        </div>
        <strong class="cp-metric-value cp-num">{{ activeBreakersCount }}</strong>
        <div class="cp-metric-meta">
          <RouterLink to="/traffic/breakers" class="cp-inline-link">进入熔断锁管理 →</RouterLink>
        </div>
      </article>

      <article class="cp-card cp-metric-card" data-testid="summary-countdowns-card">
        <div class="cp-metric-head">
          <span class="cp-metric-icon-box is-danger" aria-hidden="true">
            <CpIcon name="clock" :size="20" />
          </span>
          <span class="cp-metric-label">待销毁倒计时 / 预警</span>
        </div>
        <strong class="cp-metric-value cp-num">{{ activeCountdownsCount }}</strong>
        <div class="cp-metric-meta">
          <RouterLink to="/traffic/countdowns" class="cp-inline-link">进入倒计时中心 →</RouterLink>
        </div>
      </article>
    </div>

    <!-- Level 1 (Admin Shared Pools) & Level 2 (User Quota Ledger) -->
    <div class="cp-grid-2">
      <section v-if="isAdmin" class="cp-card" data-testid="admin-pools-summary-card" aria-labelledby="l1-pools-heading">
        <div class="cp-traffic-card-header">
          <div>
            <h2 id="l1-pools-heading" class="cp-ledger-heading">
              一级账本：AWS 共享流量池摘要
            </h2>
            <p class="cp-field-help">
              按 AWS Account ID、区域、等价套餐组与 UTC 月份（{{ periodInput }}）聚合并发槽位额度。
            </p>
          </div>
          <RouterLink to="/traffic/pools" class="cp-btn cp-btn-sm">全部池详情</RouterLink>
        </div>

        <div v-if="loading" class="cp-form-stack" style="margin-top: 12px">
          <div class="cp-skeleton-line" style="width: 75%" />
          <div class="cp-skeleton-line" style="width: 55%" />
        </div>
        <EmptyState
          v-else-if="pools.length === 0"
          title="当前 UTC 月份暂无共享流量池账本"
          description="请切换 UTC 账期月份或先在云账号同步 Lightsail 实例。"
          icon="globe"
        />
        <div v-else class="cp-form-stack" style="margin-top: 12px">
          <div
            v-for="pool in pools.slice(0, 3)"
            :key="pool.id"
            class="cp-notice-box cp-pool-summary-item"
          >
            <div class="cp-row-actions" style="justify-content: space-between">
              <RouterLink :to="`/traffic/pools/${pool.id}`" class="cp-inline-link">
                {{ pool.account_alias || pool.account_id }} · {{ pool.region }} · {{ pool.bundle_equivalence_group }}
              </RouterLink>
              <span :class="getRegionalAllowanceInfo(pool.region).badgeClass">
                {{ getRegionalAllowanceInfo(pool.region).badgeLabel }}
              </span>
            </div>
            <div class="cp-field-help cp-num" style="margin-top: 6px">
              已用 {{ formatBytesBinary(pool.used_bytes) }}
              <span v-if="pool.total_allowance_bytes > 0">
                / 并存额度 {{ formatBytesBinary(pool.total_allowance_bytes) }}
                （剩余 {{ formatBytesBinary(pool.remaining_bytes) }}）
              </span>
              <span v-else> / 额度未知（隐藏比例条）</span>
            </div>
            <div
              v-if="safeQuotaPercent(pool.used_bytes, pool.total_allowance_bytes)"
              class="cp-progress-track"
              style="margin-top: 6px; height: 8px"
            >
              <div
                class="cp-progress-fill"
                :class="{
                  warn: (safeQuotaPercent(pool.used_bytes, pool.total_allowance_bytes)?.barWidth ?? 0) >= 85,
                  danger: (safeQuotaPercent(pool.used_bytes, pool.total_allowance_bytes)?.barWidth ?? 0) >= 95,
                }"
                :style="{ width: `${safeQuotaPercent(pool.used_bytes, pool.total_allowance_bytes)?.barWidth ?? 0}%` }"
              />
            </div>
          </div>
        </div>
      </section>

      <section v-else class="cp-card" data-testid="non-admin-pool-note" aria-labelledby="l1-boundary-heading">
        <h2 id="l1-boundary-heading" class="cp-ledger-heading">
          一级账本：共享流量池与角色权限边界
        </h2>
        <p class="cp-field-help" style="margin-top: 8px">
          当前角色为 <strong>{{ auth.role.value }}</strong>，仅可查看本人名下实例与个人汇总流量。
          AWS 账户级共享流量池及跨用户账本仅超级管理员可访问。
        </p>
        <div class="cp-row-actions" style="margin-top: 14px">
          <RouterLink to="/traffic/rules" class="cp-btn cp-btn-sm">配置本人流量策略</RouterLink>
          <RouterLink to="/traffic/breakers" class="cp-btn cp-btn-sm">查看熔断锁</RouterLink>
        </div>
      </section>

      <section class="cp-card" data-testid="user-ledger-card" aria-labelledby="l2-user-heading">
        <div class="cp-traffic-card-header">
          <div>
            <h2 id="l2-user-heading" class="cp-ledger-heading">
              二级账本：用户配额汇总（UTC 月）
            </h2>
            <p class="cp-field-help">按使用时归属与 UTC 自然月跨实例汇总，仅展示授权范围内的用量。</p>
          </div>
          <div class="cp-row-actions">
            <input
              v-model="periodInput"
              type="month"
              class="cp-input cp-period-input"
              aria-label="选择 UTC 账期月份"
              data-testid="user-period-input"
            />
            <select
              v-if="isAdmin && users.length > 0"
              v-model="selectedUserId"
              class="cp-select cp-user-select"
              aria-label="选择查看用户"
              data-testid="user-summary-select"
            >
              <option value="me">当前登录用户</option>
              <option v-for="u in users" :key="u.id" :value="u.id">
                {{ u.display_name || u.username }} ({{ u.role }})
              </option>
            </select>
          </div>
        </div>

        <div v-if="loading && !userSummary" class="cp-form-stack" style="margin-top: 12px">
          <div class="cp-skeleton-line" style="width: 70%" />
          <div class="cp-skeleton-line" style="width: 50%" />
        </div>
        <div v-else-if="userSummary" class="cp-form-stack" style="margin-top: 14px">
          <div class="cp-row-actions">
            <span class="cp-badge cp-num">UTC 账期：{{ userSummary.period }}</span>
            <span :class="COMPLETENESS_META[userSummary.completeness].badgeClass">
              {{ COMPLETENESS_META[userSummary.completeness].label }}
            </span>
          </div>
          <div class="cp-num">
            <strong>已用：</strong>{{ formatBytesBinary(userSummary.total_bytes) }}
            <span class="cp-text-muted">（{{ formatBytesDecimal(userSummary.total_bytes) }}）</span>
            <span v-if="userSummary.budget_bytes !== null && userSummary.budget_bytes > 0">
              / 预算上限：{{ formatBytesBinary(userSummary.budget_bytes) }}
            </span>
            <span v-else> / 个人预算无限额</span>
          </div>
          <div
            v-if="userQuotaPct"
            class="cp-progress-track"
            role="progressbar"
            :aria-valuenow="Math.round(userQuotaPct.barWidth)"
            aria-valuemin="0"
            aria-valuemax="100"
            aria-label="用户流量预算进度"
          >
            <div
              class="cp-progress-fill"
              :class="{ warn: userQuotaPct.barWidth >= 80, danger: userQuotaPct.barWidth >= 95 }"
              :style="{ width: `${userQuotaPct.barWidth}%` }"
            />
          </div>
          <div class="cp-field-help cp-num">
            剩余预算：{{
              userSummary.remaining_bytes !== undefined && userSummary.remaining_bytes !== null
                ? `${formatBytesBinary(userSummary.remaining_bytes)}（${formatBytesDecimal(userSummary.remaining_bytes)}）`
                : '按实际套餐或无限额'
            }}
          </div>
        </div>
      </section>
    </div>

    <!-- Level 3: Instance Traffic, TrafficTrendChart, Freshness, Half-Open Buckets -->
    <section class="cp-card" data-testid="instance-traffic-section" aria-labelledby="l3-instance-heading">
      <div class="cp-traffic-card-header">
        <div>
          <h2 id="l3-instance-heading" class="cp-ledger-heading">
            三级账本：单实例流量趋势与时间桶明细
          </h2>
          <p class="cp-field-help">
            入站 + 出站双向控制总量；缺口（<code>missing</code>）与负数异常（<code>negative_anomaly</code>）按 <code>null</code> 断线处理，真实 0 值正常落点。
          </p>
        </div>
        <div class="cp-row-actions">
          <DisabledActionHint
            id="refresh-traffic"
            :disabled="isReadonly || !selectedInstanceId"
            :reason-code="isReadonly ? 'READONLY_OR_INSUFFICIENT_SCOPE' : undefined"
            :reason="!selectedInstanceId ? '请先选择一个实例' : undefined"
          >
            <template #default="{ describedBy, title, disabled }">
              <button
                type="button"
                class="cp-btn cp-btn-primary cp-btn-sm"
                :disabled="disabled || refreshing"
                :aria-describedby="describedBy"
                :title="title"
                :aria-busy="refreshing"
                data-testid="manual-refresh-btn"
                @click="handleManualRefresh"
              >
                <CpIcon name="refresh" :size="15" />
                <span>{{ refreshing ? '刷新采集中…' : '手动刷新采集' }}</span>
              </button>
            </template>
          </DisabledActionHint>

          <button
            type="button"
            class="cp-btn cp-btn-sm"
            :disabled="!selectedInstanceId || exporting"
            data-testid="export-csv-btn"
            @click="handleExport('csv')"
          >
            <CpIcon name="download" :size="15" />
            <span>导出 CSV</span>
          </button>
          <button
            type="button"
            class="cp-btn cp-btn-sm"
            :disabled="!selectedInstanceId || exporting"
            data-testid="export-json-btn"
            @click="handleExport('json')"
          >
            <CpIcon name="download" :size="15" />
            <span>导出 JSON</span>
          </button>
        </div>
      </div>

      <div class="cp-filter-bar" style="margin-top: 14px">
        <div class="cp-filter-item cp-field-group">
          <label for="traffic-instance-select">目标实例</label>
          <select
            id="traffic-instance-select"
            v-model="selectedInstanceId"
            class="cp-select"
            data-testid="instance-select"
          >
            <option value="" disabled>请选择实例</option>
            <option v-for="inst in instances" :key="inst.id" :value="inst.id">
              {{ inst.alias }} ({{ inst.cloud_name }} · {{ inst.region }} · gen={{ inst.generation }})
            </option>
          </select>
        </div>

        <div class="cp-filter-item cp-field-group">
          <label for="traffic-preset-select">统计窗口 (UTC)</label>
          <select
            id="traffic-preset-select"
            v-model="preset"
            class="cp-select"
            data-testid="preset-select"
          >
            <option value="this_month">本月 (UTC 自然月)</option>
            <option value="last_24h">近 24 小时</option>
            <option value="last_30d">近 30 天</option>
            <option value="custom">自定义 UTC 区间</option>
          </select>
        </div>

        <div class="cp-filter-item cp-field-group">
          <label for="traffic-granularity-select">非重叠汇总粒度</label>
          <select
            id="traffic-granularity-select"
            v-model="granularity"
            class="cp-select"
            data-testid="granularity-select"
          >
            <option value="300s">300 秒事实桶</option>
            <option value="hourly">小时汇总</option>
            <option value="daily">日汇总</option>
          </select>
        </div>

        <div class="cp-filter-item cp-field-group">
          <label for="traffic-forecast-select">趋势预测叠加</label>
          <select
            id="traffic-forecast-select"
            v-model="showForecast"
            class="cp-select"
            data-testid="forecast-select"
          >
            <option :value="true">显示线性趋势预测</option>
            <option :value="false">仅展示实测采样桶</option>
          </select>
        </div>

        <template v-if="preset === 'custom'">
          <div class="cp-filter-item cp-field-group">
            <label for="traffic-start-input">开始时间 (UTC)</label>
            <input id="traffic-start-input" v-model="customStart" type="datetime-local" class="cp-input" />
          </div>
          <div class="cp-filter-item cp-field-group">
            <label for="traffic-end-input">结束时间 (UTC)</label>
            <input id="traffic-end-input" v-model="customEnd" type="datetime-local" class="cp-input" />
          </div>
          <button type="button" class="cp-btn cp-btn-sm" @click="loadInstanceTraffic">
            应用区间
          </button>
        </template>
      </div>

      <EmptyState
        v-if="instances.length === 0 && !loading"
        title="暂无纳管实例"
        :description="isAdmin ? '请先在云账号同步或创建服务器。' : '请联系管理员授权或创建服务器。'"
        icon="instances"
        style="margin-top: 16px"
      />

      <template v-else-if="instanceSummary">
        <div
          v-if="hasStaleOrGapWarning"
          class="cp-notice-box cp-notice-warning"
          style="margin-top: 14px"
          role="status"
          data-testid="stale-gap-warning"
        >
          <strong>数据完整性提醒：</strong>
          <span v-if="instanceSummary.stale">指标已超过 15 分钟未更新（stale=true），已暂停依赖额度的百分比自动策略；</span>
          <span v-if="(instanceSummary.gap_count ?? 0) > 0">
            存在 {{ instanceSummary.gap_count }} 个缺口桶（图表中已按 null 断开显示，未按 0 填充，不解除熔断锁）；
          </span>
          <span>完整度状态：{{ COMPLETENESS_META[instanceSummary.completeness].label }}。</span>
        </div>

        <div class="cp-grid-4" style="margin-top: 14px">
          <div class="cp-notice-box">
            <div class="cp-metric-label">入站 (NetworkIn)</div>
            <strong class="cp-num cp-breakdown-val">{{ formatBytesBinary(instanceSummary.network_in_bytes) }}</strong>
            <div class="cp-field-help cp-num">{{ formatBytesDecimal(instanceSummary.network_in_bytes) }}</div>
          </div>
          <div class="cp-notice-box">
            <div class="cp-metric-label">出站 (NetworkOut)</div>
            <strong class="cp-num cp-breakdown-val">{{ formatBytesBinary(instanceSummary.network_out_bytes) }}</strong>
            <div class="cp-field-help cp-num">{{ formatBytesDecimal(instanceSummary.network_out_bytes) }}</div>
          </div>
          <div class="cp-notice-box">
            <div class="cp-metric-label">控制合计 (In + Out)</div>
            <strong class="cp-num cp-breakdown-val">{{ formatBytesBinary(instanceSummary.total_bytes) }}</strong>
            <div class="cp-field-help cp-num">{{ formatBytesDecimal(instanceSummary.total_bytes) }}</div>
          </div>
          <div class="cp-notice-box">
            <div class="cp-metric-label">
              套餐额度 / 使用率
              <span v-if="selectedInstance" :class="getRegionalAllowanceInfo(selectedInstance.region).badgeClass" style="margin-left: 4px">
                {{ getRegionalAllowanceInfo(selectedInstance.region).badgeLabel }}
              </span>
            </div>
            <strong class="cp-num cp-breakdown-val">
              {{
                instanceSummary.quota_bytes !== null && instanceSummary.quota_bytes > 0
                  ? `${formatBytesBinary(instanceSummary.quota_bytes)} (${instanceQuotaPct?.percentText ?? '—'})`
                  : '额度未知（仅计字节）'
              }}
            </strong>
            <div v-if="instanceSummary.quota_bytes !== null && instanceSummary.quota_bytes > 0" class="cp-field-help cp-num">
              十进制 {{ formatBytesDecimal(instanceSummary.quota_bytes) }}
            </div>
          </div>
        </div>

        <div class="cp-row-actions" style="margin-top: 12px">
          <span :class="COMPLETENESS_META[instanceSummary.completeness].badgeClass">
            {{ COMPLETENESS_META[instanceSummary.completeness].label }}
          </span>
          <span class="cp-badge">
            额度来源：{{ QUOTA_SOURCE_META[instanceSummary.quota_source] }}
          </span>
          <span class="cp-field-help cp-num">
            覆盖截止：{{ formatUtcDateTime(instanceSummary.coverage_end_at ?? instanceSummary.period_end) }}
            · 上次采集：{{ formatUtcDateTime(instanceSummary.last_collected_at) }}
            · 下次采集：{{ formatUtcDateTime(instanceSummary.next_collection_at) }}
          </span>
        </div>

        <div
          v-if="instanceQuotaPct"
          class="cp-progress-track"
          style="margin-top: 12px"
          role="progressbar"
          :aria-valuenow="Math.round(instanceQuotaPct.barWidth)"
          aria-valuemin="0"
          aria-valuemax="100"
          aria-label="实例本月控制流量占套餐额度百分比"
        >
          <div
            class="cp-progress-fill"
            :class="{ warn: instanceQuotaPct.barWidth >= 85, danger: instanceQuotaPct.barWidth >= 95 }"
            :style="{ width: `${instanceQuotaPct.barWidth}%` }"
          />
        </div>

        <div class="cp-trend-chart-wrap" style="margin-top: 16px" data-testid="traffic-trend-chart-wrap">
          <TrafficTrendChart
            :points="chartPoints"
            :loading="detailLoading"
            :error="detailError"
            unit-mode="auto"
            :show-forecast="showForecast"
            :height="280"
            title="单实例双向流量趋势与预测"
            empty-text="当前统计窗口暂无采样数据"
            @retry="loadInstanceTraffic"
          />
        </div>

        <!-- Expandable Half-Open Bucket Details & Quality Badges -->
        <div class="cp-bucket-section" style="margin-top: 16px">
          <div class="cp-traffic-card-header">
            <h3 style="margin: 0; font-size: 15px; font-weight: 700">
              半开时间桶明细 [start, end) 与数据质量标记（共 {{ sortedBuckets.length }} 桶）
            </h3>
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :aria-expanded="showBucketDetails"
              data-testid="toggle-bucket-details-btn"
              @click="showBucketDetails = !showBucketDetails"
            >
              <CpIcon :name="showBucketDetails ? 'chevron-down' : 'chevron-right'" :size="15" />
              <span>{{ showBucketDetails ? '收起时间桶明细' : '展开时间桶明细' }}</span>
            </button>
          </div>

          <template v-if="showBucketDetails">
            <div v-if="sortedBuckets.length === 0" class="cp-empty-state" style="margin-top: 10px">
              当前窗口暂无时间桶记录
            </div>
            <template v-else>
              <div class="cp-table-card" style="margin-top: 10px" data-testid="bucket-details-table">
                <div class="cp-table-wrap">
                  <table class="cp-table">
                    <thead>
                      <tr>
                        <th>半开时间区间 [bucket_start, bucket_end)</th>
                        <th>粒度</th>
                        <th>入站</th>
                        <th>出站</th>
                        <th>双向合计</th>
                        <th>质量状态</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="b in sortedBuckets" :key="b.bucket_start">
                        <td class="cp-mono cp-num" style="font-size: 13px">
                          {{ formatHalfOpenBucketRange(b.bucket_start, b.bucket_end) }}
                        </td>
                        <td class="cp-num">{{ b.granularity_seconds }}s</td>
                        <td class="cp-num">
                          {{ b.network_in_bytes !== null ? formatBytesBinary(b.network_in_bytes) : '— (缺失)' }}
                        </td>
                        <td class="cp-num">
                          {{ b.network_out_bytes !== null ? formatBytesBinary(b.network_out_bytes) : '— (缺失)' }}
                        </td>
                        <td class="cp-num">
                          {{ b.total_bytes !== null ? formatBytesBinary(b.total_bytes) : '— (缺失)' }}
                        </td>
                        <td>
                          <span :class="BUCKET_STATUS_META[b.status].badgeClass">
                            {{ BUCKET_STATUS_META[b.status].label }}
                          </span>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>

              <div class="cp-mobile-cards" style="margin-top: 10px">
                <div v-for="b in sortedBuckets" :key="b.bucket_start" class="cp-mobile-card">
                  <div class="cp-mobile-card-row">
                    <strong class="cp-mono" style="font-size: 12px">
                      {{ formatHalfOpenBucketRange(b.bucket_start, b.bucket_end) }}
                    </strong>
                    <span :class="BUCKET_STATUS_META[b.status].badgeClass">
                      {{ BUCKET_STATUS_META[b.status].label }}
                    </span>
                  </div>
                  <div class="cp-mobile-card-row cp-num">
                    <span>入站 / 出站</span>
                    <span>
                      {{ b.network_in_bytes !== null ? formatBytesBinary(b.network_in_bytes) : '—' }} /
                      {{ b.network_out_bytes !== null ? formatBytesBinary(b.network_out_bytes) : '—' }}
                    </span>
                  </div>
                  <div class="cp-mobile-card-row cp-num">
                    <span>双向合计</span>
                    <strong>{{ b.total_bytes !== null ? formatBytesBinary(b.total_bytes) : '—' }}</strong>
                  </div>
                </div>
              </div>
            </template>
          </template>
        </div>
      </template>

      <div v-else-if="detailLoading" style="margin-top: 14px" aria-busy="true">
        <div class="cp-skeleton-chart" />
      </div>
    </section>
  </section>
</template>

<style scoped>
.cp-traffic-card-header {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.cp-ledger-heading {
  margin: 0;
  font-size: 18px;
  line-height: 26px;
  font-weight: 700;
  color: var(--cp-text);
}

.cp-metric-head {
  display: flex;
  align-items: center;
  gap: 10px;
}

.cp-metric-icon-box {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 38px;
  height: 38px;
  border-radius: 11px;
  flex-shrink: 0;
}

.cp-metric-icon-box.is-hero {
  background: rgba(255, 255, 255, 0.14);
  color: #FFFFFF;
}

.cp-metric-icon-box.is-mint {
  background: var(--cp-primary-bg);
  color: var(--cp-primary);
}

.cp-metric-icon-box.is-amber {
  background: var(--cp-warning-bg);
  color: var(--cp-warning);
}

.cp-metric-icon-box.is-danger {
  background: var(--cp-danger-bg);
  color: var(--cp-danger);
}

.cp-metric-label.is-hero,
.cp-metric-meta.is-hero {
  color: rgba(255, 255, 255, 0.86);
}

.cp-progress-hero {
  background: rgba(255, 255, 255, 0.18);
  height: 8px;
  margin-top: 6px;
}

.cp-progress-fill.is-hero {
  background: #6DFFDB;
}

.cp-inline-link {
  color: var(--cp-primary);
  font-weight: 600;
  text-decoration: none;
}

.cp-inline-link:hover {
  text-decoration: underline;
}

.cp-period-input {
  width: 155px;
}

.cp-user-select {
  width: 175px;
}

.cp-breakdown-val {
  display: block;
  margin-top: 4px;
  font-size: 18px;
  color: var(--cp-text);
}

.cp-trend-chart-wrap {
  padding: 16px;
  border: 1px solid var(--cp-border);
  border-radius: var(--cp-radius-compact);
  background: var(--cp-surface);
}
</style>
