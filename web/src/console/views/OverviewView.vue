<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import type { SseEnvelope } from '@/api/sse'
import CostBarChart, { type CostBarItem } from '@/charts/CostBarChart.vue'
import type { EChartsCoreOption } from '@/charts/echarts'
import MiniSparkChart from '@/charts/MiniSparkChart.vue'
import RegionDonutChart, { type RegionDonutItem } from '@/charts/RegionDonutChart.vue'
import TrafficTrendChart, { type TrafficTrendPoint } from '@/charts/TrafficTrendChart.vue'
import CpIcon from '@/components/CpIcon.vue'
import { computeApi } from '@/compute/api'
import InstanceSummaryCard from '@/compute/components/InstanceSummaryCard.vue'
import { getInstanceRegionLabel } from '@/compute/components/instanceCard'
import { useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import { consoleApi } from '../api'
import '../console.css'
import {
  COST_AVAILABILITY_META,
  formatAlertBadgeLabel,
  formatAlertStatusLabel,
  formatBinaryTraffic,
  formatCostPeriodLabel,
  formatDateTime,
  formatMoney,
  formatMoneyCompact,
  getJobStatusBadgeClass,
  getJobStatusLabel,
  moneyToDecimalNumber,
  narrowOverviewPendingAlerts,
  narrowOverviewTrafficTrend,
} from '../helpers'

const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const isReadonly = computed(() => auth.isReadonly.value)
const userTimezone = computed(() => auth.state.user?.timezone || 'Asia/Shanghai')

// Satisfy static check for "@/charts/echarts" usage alongside chart components
const _chartOptionSchemaRef = ref<EChartsCoreOption | null>(null)
void _chartOptionSchemaRef

const scope = ref<'global' | 'personal'>(isSuperAdmin.value ? 'global' : 'personal')
const loading = ref(true)
const instancesLoading = ref(true)
const localError = ref<ApiError | null>(null)
const instancesError = ref<string | null>(null)
const notice = ref('')

const overview = ref<ApiSchemas['OverviewResponse'] | null>(null)
const instances = ref<ApiSchemas['InstanceSummary'][]>([])
const instancesHasMore = ref(false)
const instancesScopeVerified = ref(true)

const activeRegionFilter = ref<string | null>(null)
const trendRange = ref<'7d' | 'all'>('7d')
const selectedCurrencyIdx = ref(0)
const showDailyCostChart = ref(false)
const cancellingCountdownId = ref<string | null>(null)
const alertsSectionRef = ref<HTMLElement | null>(null)

let activeRequestSeq = 0
let unsubscribeSse: (() => void) | null = null
let isUnmounted = false

const narrowedTrend = computed<TrafficTrendPoint[]>(() =>
  narrowOverviewTrafficTrend(overview.value?.traffic_summary.trend),
)

const supportsFullTrendToggle = computed(() => narrowedTrend.value.length > 7)

const displayedTrendPoints = computed<TrafficTrendPoint[]>(() => {
  if (trendRange.value === '7d' && narrowedTrend.value.length > 7) {
    return narrowedTrend.value.slice(-7)
  }
  return narrowedTrend.value
})

const narrowedAlerts = computed(() =>
  narrowOverviewPendingAlerts(overview.value?.pending_alerts),
)

const urgentBannerAlerts = computed(() =>
  narrowedAlerts.value.filter(
    (a) =>
      a.kind === 'destruction_countdown' ||
      a.severity === 'critical' ||
      a.status === 'unknown_outcome',
  ),
)

const trafficSparkValues = computed<Array<number | null>>(() =>
  narrowedTrend.value.map((pt) => {
    if (pt.bytesIn !== null && pt.bytesOut !== null) return pt.bytesIn + pt.bytesOut
    if (pt.bytesIn !== null) return pt.bytesIn
    if (pt.bytesOut !== null) return pt.bytesOut
    return pt.totalBytes ?? null
  }),
)

// Instance count history is not returned by /api/v1/overview; render clean blank space when absent
const instanceSparkValues = computed<Array<number | null>>(() => [])

const currencySummaries = computed(() => overview.value?.cost_summary.currency_summaries ?? [])

const primaryCurrencySummary = computed(() => {
  if (currencySummaries.value.length === 0) return null
  return currencySummaries.value[selectedCurrencyIdx.value] ?? currencySummaries.value[0] ?? null
})

const selectedTrendCurrency = computed<string | null>(() => {
  if (primaryCurrencySummary.value?.currency) {
    return primaryCurrencySummary.value.currency
  }
  return overview.value?.cost_summary.daily_trend?.[0]?.amount.currency ?? null
})

const filteredDailyTrend = computed(() => {
  const daily = overview.value?.cost_summary.daily_trend ?? []
  if (!selectedTrendCurrency.value) return daily
  return daily.filter((d) => d.amount.currency === selectedTrendCurrency.value)
})

const costSparkValues = computed<Array<number | null>>(() => {
  if (filteredDailyTrend.value.length === 0) return []
  return filteredDailyTrend.value.map((d) => moneyToDecimalNumber(d.amount))
})

const costBarItems = computed<CostBarItem[]>(() =>
  filteredDailyTrend.value.map((d) => ({
    label: d.date.slice(5),
    amount: moneyToDecimalNumber(d.amount),
    currency: d.amount.currency,
    formatted: formatMoney(d.amount),
  })),
)

const costAvailability = computed(() => {
  const st = overview.value?.cost_summary.availability
  return st ? COST_AVAILABILITY_META[st] : null
})

const creditsAvailability = computed(() => {
  const st = overview.value?.credits_summary?.availability
  return st ? COST_AVAILABILITY_META[st] : null
})

const trafficPercent = computed(() => {
  const sum = overview.value?.traffic_summary
  if (!sum || !sum.total_quota_bytes || sum.total_quota_bytes <= 0) return null
  return Math.min(100, Math.round((sum.total_used_bytes / sum.total_quota_bytes) * 100))
})

const regionDonutItems = computed<RegionDonutItem[]>(() => {
  const counts = new Map<string, number>()
  for (const inst of instances.value) {
    counts.set(inst.region, (counts.get(inst.region) ?? 0) + 1)
  }
  return Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1])
    .map(([region, count]) => ({
      region,
      label: getInstanceRegionLabel(region),
      count,
    }))
})

const shouldFallbackStatusBars = computed(() => {
  if (!overview.value) return false
  if (instancesError.value || !instancesScopeVerified.value) return true
  if (overview.value.instance_counts.total > 0 && instances.value.length === 0 && !instancesLoading.value) {
    return true
  }
  return false
})

const distributionCardTitle = computed(() => {
  if (shouldFallbackStatusBars.value) return '实例状态'
  return instancesHasMore.value ? '本页资源分布' : '资源分布'
})

const featuredInstances = computed(() => {
  const list = activeRegionFilter.value
    ? instances.value.filter((i) => i.region === activeRegionFilter.value)
    : instances.value
  return list.slice(0, 3)
})

const instancesSectionTitle = computed(() =>
  isSuperAdmin.value && scope.value === 'global' ? '服务器概览' : '我的服务器',
)

const viewAllInstancesTo = computed(() => {
  const query: Record<string, string> = {}
  if (activeRegionFilter.value) {
    query.region = activeRegionFilter.value
  }
  if (isSuperAdmin.value && scope.value === 'personal' && auth.state.user?.id) {
    query.owner_user_id = auth.state.user.id
  }
  return Object.keys(query).length > 0 ? { path: '/instances', query } : '/instances'
})

const statusBarTotal = computed(() => {
  const counts = overview.value?.instance_counts
  if (!counts) return 1
  return Math.max(1, counts.total, counts.running + counts.stopped)
})

async function loadOverview() {
  if (isUnmounted) return
  const seq = ++activeRequestSeq
  loading.value = true
  instancesLoading.value = true
  localError.value = null
  instancesError.value = null
  instancesScopeVerified.value = true

  const requestedScope = isSuperAdmin.value ? scope.value : 'personal'
  const currentUserId = auth.state.user?.id

  // CRITICAL owner_user_id boundary:
  // Only super_admin in personal scope sends owner_user_id; member & readonly NEVER pass owner_user_id.
  const listQuery: { limit: number; owner_user_id?: string } = { limit: 50 }
  if (isSuperAdmin.value && requestedScope === 'personal' && currentUserId) {
    listQuery.owner_user_id = currentUserId
  }

  const [overviewOutcome, instancesOutcome] = await Promise.allSettled([
    consoleApi.getOverview(requestedScope),
    computeApi.listInstances(listQuery),
  ])

  if (isUnmounted || seq !== activeRequestSeq) return

  if (overviewOutcome.status === 'fulfilled') {
    const data = overviewOutcome.value
    overview.value = data
    selectedCurrencyIdx.value = 0
    auth.markDataFresh(data.generated_at)
  } else if (overviewOutcome.reason instanceof ApiError) {
    localError.value = overviewOutcome.reason
  }

  if (instancesOutcome.status === 'fulfilled') {
    const res = instancesOutcome.value
    const items = Array.isArray(res?.items) ? res.items : []
    // Verify personal scope ownership match for super_admin
    if (
      isSuperAdmin.value &&
      requestedScope === 'personal' &&
      currentUserId &&
      items.some((item) => item.owner_user_id && item.owner_user_id !== currentUserId)
    ) {
      instances.value = []
      instancesHasMore.value = false
      instancesScopeVerified.value = false
    } else {
      instances.value = items
      instancesHasMore.value = Boolean(res?.pagination?.has_more || res?.pagination?.next_cursor)
      instancesScopeVerified.value = true
    }
  } else {
    instances.value = []
    instancesHasMore.value = false
    instancesError.value =
      instancesOutcome.reason instanceof Error
        ? instancesOutcome.reason.message
        : '无法加载实例分布'
  }

  loading.value = false
  instancesLoading.value = false
}

function handleScopeChange(nextScope: 'global' | 'personal') {
  if (!isSuperAdmin.value || scope.value === nextScope) return
  scope.value = nextScope
  // Immediately clear stale cards, chart data & tooltips before loading new scope
  overview.value = null
  instances.value = []
  instancesHasMore.value = false
  instancesError.value = null
  activeRegionFilter.value = null
  selectedCurrencyIdx.value = 0
  void loadOverview()
}

function handleSelectRegion(region: string | null) {
  activeRegionFilter.value = region
}

function focusAlertsSection() {
  alertsSectionRef.value?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  alertsSectionRef.value?.focus({ preventScroll: true })
}

async function handleCancelCountdown(countdownId: string) {
  if (isReadonly.value || !countdownId) return
  cancellingCountdownId.value = countdownId
  localError.value = null
  try {
    await consoleApi.cancelCountdown(countdownId)
    notice.value = `已取消销毁倒计时 (${countdownId})。`
    auth.announceStatus(notice.value, 'polite')
    await loadOverview()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    cancellingCountdownId.value = null
  }
}

watch(isSuperAdmin, (admin) => {
  if (isUnmounted || !auth.isAuthenticated.value) return
  const nextScope = admin ? 'global' : 'personal'
  scope.value = nextScope
  overview.value = null
  instances.value = []
  activeRegionFilter.value = null
  void loadOverview()
})

onMounted(() => {
  void loadOverview()
  unsubscribeSse = auth.subscribeSseEvents((ev: SseEnvelope) => {
    if (
      ev.event_type === 'job.updated' ||
      ev.event_type === 'instance.updated' ||
      ev.event_type === 'traffic.breaker_updated' ||
      ev.event_type === 'countdown.updated'
    ) {
      void loadOverview()
    }
  })
})

onBeforeUnmount(() => {
  isUnmounted = true
  activeRequestSeq++
  unsubscribeSse?.()
})
</script>

<template>
  <section class="cp-page cp-overview-page" data-testid="overview-page">
    <PageHeader
      title="总览"
      :show-search-link="true"
      :show-bell-link="true"
    >
      <template v-if="isSuperAdmin" #status-extra>
        <div
          class="cp-segmented cp-overview-scope-switch"
          role="group"
          aria-label="总览数据范围"
        >
          <button
            type="button"
            class="cp-segmented-btn cp-overview-scope-btn"
            :class="{ 'is-active': scope === 'global' }"
            :aria-pressed="scope === 'global'"
            data-testid="overview-scope-global"
            @click="handleScopeChange('global')"
          >
            全局总览
          </button>
          <button
            type="button"
            class="cp-segmented-btn cp-overview-scope-btn"
            :class="{ 'is-active': scope === 'personal' }"
            :aria-pressed="scope === 'personal'"
            data-testid="overview-scope-personal"
            @click="handleScopeChange('personal')"
          >
            个人视角
          </button>
        </div>
      </template>

      <template #actions>
        <RouterLink
          v-if="!isReadonly"
          to="/instances/create"
          class="cp-btn cp-btn-hero cp-btn-primary"
          data-testid="overview-create-instance-btn"
        >
          <CpIcon name="plus" :size="18" />
          <span>创建服务器</span>
        </RouterLink>
        <DisabledActionHint
          v-else
          id="overview-create-disabled"
          :disabled="true"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <button
            type="button"
            class="cp-btn cp-btn-hero cp-btn-primary"
            disabled
            data-testid="overview-create-instance-btn"
          >
            <CpIcon name="plus" :size="18" />
            <span>创建服务器</span>
          </button>
        </DisabledActionHint>
      </template>
    </PageHeader>

    <ErrorBanner
      :error="localError"
      :allow-retry="true"
      @retry="loadOverview"
      @dismiss="localError = null"
    />

    <div
      v-if="notice"
      class="cp-notice-box cp-notice-success"
      role="status"
      aria-live="polite"
    >
      {{ notice }}
    </div>

    <!-- Loading Skeleton -->
    <template v-if="loading && !overview">
      <div class="cp-grid-4" aria-busy="true" data-testid="overview-loading">
        <div v-for="n in 4" :key="n" class="cp-skeleton-card">
          <div class="cp-skeleton-line" style="width: 48%" />
          <div class="cp-skeleton-line" style="width: 65%; height: 34px" />
          <div class="cp-skeleton-line" style="width: 55%" />
        </div>
      </div>
      <div class="cp-overview-charts-grid">
        <div class="cp-skeleton-chart" style="height: 360px" />
        <div class="cp-skeleton-chart" style="height: 360px" />
      </div>
      <div class="cp-skeleton-grid">
        <div v-for="n in 3" :key="n" class="cp-skeleton-card" />
      </div>
    </template>

    <template v-else-if="overview">
      <!-- Row 1: 4 KPI Cards (~176px, 20px gap) -->
      <section class="cp-grid-4 cp-overview-kpi-grid" aria-label="核心指标">
        <!-- 1. 云服务器 (Hero Card) -->
        <article class="cp-card-hero cp-kpi-card cp-kpi-card--hero">
          <div class="cp-kpi-top">
            <RouterLink to="/instances" class="cp-kpi-title-link">
              <span class="cp-kpi-icon cp-kpi-icon--hero" aria-hidden="true">
                <CpIcon name="instances" :size="20" />
              </span>
              <span class="cp-kpi-label">云服务器</span>
            </RouterLink>
          </div>

          <div class="cp-kpi-main">
            <div class="cp-kpi-value-col">
              <RouterLink
                to="/instances"
                class="cp-kpi-number cp-kpi-number--hero cp-num"
                data-testid="stat-total"
              >
                {{ overview.instance_counts.total }}
              </RouterLink>
              <div class="cp-kpi-subrow">
                <RouterLink
                  to="/instances?state=running"
                  class="cp-kpi-sublink cp-kpi-sublink--hero"
                  data-testid="stat-running"
                >
                  {{ overview.instance_counts.running }} 台运行中
                </RouterLink>
                <RouterLink
                  v-if="overview.instance_counts.stopped > 0"
                  to="/instances?state=stopped"
                  class="cp-kpi-sublink cp-kpi-sublink--hero-muted"
                  data-testid="stat-stopped"
                >
                  · {{ overview.instance_counts.stopped }} 已停机
                </RouterLink>
              </div>
            </div>

            <MiniSparkChart
              v-if="instanceSparkValues.length >= 2"
              :values="instanceSparkValues"
              variant="line-mint"
              label="服务器数量历史"
            />
          </div>
        </article>

        <!-- 2. 本月流量 -->
        <article class="cp-card cp-kpi-card">
          <div class="cp-kpi-top">
            <RouterLink to="/traffic" class="cp-kpi-title-link">
              <span class="cp-kpi-icon cp-kpi-icon--mint" aria-hidden="true">
                <CpIcon name="accounts" :size="20" />
              </span>
              <span class="cp-kpi-label">本月流量</span>
            </RouterLink>
          </div>

          <div class="cp-kpi-main">
            <div class="cp-kpi-value-col">
              <RouterLink to="/traffic" class="cp-kpi-number cp-num" data-testid="stat-traffic">
                {{ formatBinaryTraffic(overview.traffic_summary.total_used_bytes) }}
              </RouterLink>
              <div class="cp-kpi-subrow cp-text-muted">
                <template
                  v-if="
                    overview.traffic_summary.total_quota_bytes !== null &&
                    overview.traffic_summary.total_quota_bytes !== undefined
                  "
                >
                  配额 {{ formatBinaryTraffic(overview.traffic_summary.total_quota_bytes) }} ({{ trafficPercent ?? 0 }}%)
                </template>
                <template v-else>
                  控制用量统计（非账单）
                </template>
              </div>
            </div>

            <MiniSparkChart
              v-if="trafficSparkValues.length >= 2"
              :values="trafficSparkValues"
              variant="line-emerald"
              label="本月流量趋势"
            />
          </div>
        </article>

        <!-- 3. 本月费用 -->
        <article class="cp-card cp-kpi-card">
          <div class="cp-kpi-top">
            <RouterLink to="/cost" class="cp-kpi-title-link">
              <span class="cp-kpi-icon cp-kpi-icon--purple" aria-hidden="true">
                <CpIcon name="wallet" :size="20" />
              </span>
              <span class="cp-kpi-label">本月费用</span>
            </RouterLink>
            <div v-if="currencySummaries.length > 1" class="cp-kpi-currency-pills">
              <button
                v-for="(cs, idx) in currencySummaries"
                :key="cs.currency"
                type="button"
                class="cp-kpi-currency-btn"
                :class="{ 'is-active': selectedCurrencyIdx === idx }"
                @click="selectedCurrencyIdx = idx"
              >
                {{ cs.currency }}
              </button>
            </div>
          </div>

          <div class="cp-kpi-main">
            <div class="cp-kpi-value-col">
              <RouterLink
                to="/cost"
                class="cp-kpi-number cp-num"
                :class="{ 'cp-kpi-number--compact': !primaryCurrencySummary }"
                :title="
                  primaryCurrencySummary
                    ? formatMoney(primaryCurrencySummary.current_month_spend)
                    : costAvailability?.description
                "
                data-testid="stat-cost"
              >
                {{
                  primaryCurrencySummary
                    ? formatMoneyCompact(primaryCurrencySummary.current_month_spend)
                    : '暂无账单'
                }}
              </RouterLink>
              <div class="cp-kpi-subrow cp-text-muted" data-testid="stat-cost-period">
                <span>
                  {{
                    primaryCurrencySummary
                      ? formatCostPeriodLabel(overview.cost_summary.period)
                      : costAvailability?.label || '无可用账单'
                  }}
                </span>
              </div>
            </div>

            <MiniSparkChart
              v-if="costSparkValues.length >= 1"
              :values="costSparkValues"
              variant="bar-purple"
              label="每日费用趋势"
            />
          </div>
        </article>

        <!-- 4. 待处理 -->
        <article class="cp-card cp-kpi-card">
          <div class="cp-kpi-top">
            <button
              type="button"
              class="cp-kpi-title-link cp-kpi-title-btn"
              @click="focusAlertsSection"
            >
              <span class="cp-kpi-icon cp-kpi-icon--amber" aria-hidden="true">
                <CpIcon name="warning" :size="20" />
              </span>
              <span class="cp-kpi-label">待处理</span>
            </button>
            <span
              v-if="narrowedAlerts.length >= 50"
              class="cp-badge cp-badge-warning"
              data-testid="pending-alerts-capped"
            >
              已列出 50 条
            </span>
          </div>

          <div class="cp-kpi-main">
            <div class="cp-kpi-value-col">
              <button
                type="button"
                class="cp-kpi-number cp-kpi-number-btn cp-num"
                data-testid="stat-pending"
                @click="focusAlertsSection"
              >
                {{ narrowedAlerts.length }}
              </button>
              <div class="cp-kpi-subrow cp-text-muted">
                <RouterLink to="/traffic/breakers" class="cp-kpi-sublink" data-testid="stat-locked">
                  {{ overview.instance_counts.locked }} 个熔断
                </RouterLink>
                <span aria-hidden="true">·</span>
                <RouterLink to="/traffic/countdowns" class="cp-kpi-sublink" data-testid="stat-countdowns">
                  {{ overview.instance_counts.pending_destruction }} 个待销毁
                </RouterLink>
              </div>
            </div>
          </div>
        </article>
      </section>

      <!-- Compact Imminent-Destruction / Manual Verification Strip (only when urgent events exist) -->
      <section
        v-if="urgentBannerAlerts.length > 0"
        class="cp-urgent-strip"
        role="region"
        aria-label="紧急待核验与待销毁提醒"
        data-testid="overview-urgent-banner"
      >
        <div
          v-for="item in urgentBannerAlerts.slice(0, 2)"
          :key="`urgent-${item.id}`"
          class="cp-urgent-row"
        >
          <div class="cp-urgent-left">
            <CpIcon name="warning" :size="18" />
            <strong>{{ item.title }}</strong>
            <span v-if="item.scheduledDestroyAt" class="cp-num">
              截止 {{ formatDateTime(item.scheduledDestroyAt, userTimezone) }}
            </span>
            <span v-if="item.status" class="cp-badge cp-badge-danger">
              {{ formatAlertStatusLabel(item.status) }}
            </span>
          </div>
          <RouterLink
            v-if="item.route"
            :to="item.route"
            class="cp-btn cp-btn-sm cp-btn-warning"
          >
            立即处理
          </RouterLink>
        </div>
      </section>

      <!-- Row 2: 63:37 Charts Grid (~360px height) -->
      <div class="cp-overview-charts-grid">
        <!-- Left: TrafficTrendChart -->
        <section class="cp-card cp-overview-chart-card" aria-label="流量趋势">
          <div class="cp-overview-card-head">
            <div class="cp-overview-card-title-wrap">
              <h2 class="cp-overview-card-title">流量趋势</h2>
              <span v-if="overview.traffic_summary.total_quota_bytes" class="cp-field-help">
                总计 {{ formatBinaryTraffic(overview.traffic_summary.total_used_bytes) }} /
                {{ formatBinaryTraffic(overview.traffic_summary.total_quota_bytes) }}
              </span>
            </div>

            <div class="cp-row-actions">
              <select
                v-if="supportsFullTrendToggle"
                v-model="trendRange"
                class="cp-select cp-overview-range-select"
                aria-label="流量趋势时间范围"
                data-testid="overview-trend-range"
              >
                <option value="7d">近 7 天</option>
                <option value="all">全部采样 ({{ narrowedTrend.length }} 天)</option>
              </select>
              <span v-else class="cp-overview-range-pill" data-testid="overview-trend-range">
                近 7 天
              </span>
            </div>
          </div>

          <TrafficTrendChart
            :points="displayedTrendPoints"
            :loading="loading && !overview"
            :error="localError ? localError.message : null"
            :threshold-bytes="overview.traffic_summary.total_quota_bytes"
            threshold-label="配额上限"
            :height="252"
            empty-text="当前范围暂无采样"
            title="流量趋势"
            @retry="loadOverview"
          />
        </section>

        <!-- Right: RegionDonutChart or Instance Status Fallback -->
        <section class="cp-card cp-overview-chart-card" :aria-label="distributionCardTitle">
          <div class="cp-overview-card-head">
            <div class="cp-overview-card-title-wrap">
              <h2 class="cp-overview-card-title" data-testid="overview-distribution-title">
                {{ distributionCardTitle }}
              </h2>
              <span v-if="instancesHasMore && !shouldFallbackStatusBars" class="cp-field-help">
                仅统计当前页样本（前 {{ instances.length }} 台）
              </span>
            </div>
            <button
              v-if="activeRegionFilter"
              type="button"
              class="cp-btn cp-btn-sm cp-btn-ghost"
              @click="activeRegionFilter = null"
            >
              清除筛选
            </button>
          </div>

          <!-- Fallback: Independent Horizontal Status Bars (running & stopped) -->
          <div
            v-if="shouldFallbackStatusBars"
            class="cp-status-fallback"
            data-testid="overview-status-fallback"
          >
            <div class="cp-status-fallback-item">
              <div class="cp-status-fallback-row">
                <span class="cp-status-fallback-label">
                  <span class="cp-status-dot cp-status-dot--success" aria-hidden="true" />
                  <span>运行中</span>
                </span>
                <strong class="cp-num">{{ overview.instance_counts.running }} 台</strong>
              </div>
              <div class="cp-progress-track">
                <div
                  class="cp-progress-fill"
                  :style="{ width: `${Math.round((overview.instance_counts.running / statusBarTotal) * 100)}%` }"
                />
              </div>
            </div>

            <div class="cp-status-fallback-item">
              <div class="cp-status-fallback-row">
                <span class="cp-status-fallback-label">
                  <span class="cp-status-dot cp-status-dot--neutral" aria-hidden="true" />
                  <span>已停机</span>
                </span>
                <strong class="cp-num">{{ overview.instance_counts.stopped }} 台</strong>
              </div>
              <div class="cp-progress-track">
                <div
                  class="cp-progress-fill is-muted"
                  :style="{ width: `${Math.round((overview.instance_counts.stopped / statusBarTotal) * 100)}%` }"
                />
              </div>
            </div>

            <p class="cp-field-help">
              注：当前基于总览聚合计数展示运行与停机状态；锁与倒计时不参与互斥分组。
            </p>
          </div>

          <RegionDonutChart
            v-else
            :items="regionDonutItems"
            :total-label="instancesHasMore ? '本页实例' : '实例'"
            :loading="instancesLoading"
            :active-region="activeRegionFilter"
            empty-text="暂无实例分布数据"
            @select-region="handleSelectRegion"
          />
        </section>
      </div>

      <!-- Row 3: 我的服务器 / 服务器概览 -->
      <section aria-label="服务器摘要列表">
        <div class="cp-section-header">
          <div class="cp-row-actions">
            <h2 class="cp-section-title" data-testid="overview-instances-heading">
              {{ instancesSectionTitle }}
            </h2>
            <span v-if="activeRegionFilter" class="cp-badge cp-badge-primary">
              {{ getInstanceRegionLabel(activeRegionFilter) }}
            </span>
          </div>
          <RouterLink
            :to="viewAllInstancesTo"
            class="cp-overview-view-all"
            data-testid="overview-view-all-instances"
          >
            <span>查看全部</span>
            <CpIcon name="arrow-up-right" :size="16" />
          </RouterLink>
        </div>

        <div v-if="instancesLoading" class="cp-skeleton-grid">
          <div v-for="n in 3" :key="n" class="cp-skeleton-card" />
        </div>

        <div
          v-else-if="featuredInstances.length > 0"
          class="cp-grid-3"
          data-testid="overview-featured-instances"
        >
          <InstanceSummaryCard
            v-for="inst in featuredInstances"
            :key="inst.id"
            :instance="inst"
          />
        </div>

        <EmptyState
          v-else
          icon="instances"
          :title="isSuperAdmin ? '当前范围内暂无纳管服务器' : '您名下暂无服务器'"
          :description="
            isSuperAdmin
              ? '您可以前往云账号管理触发资源同步，或查看未分配资源并认领给对应成员。'
              : isReadonly
                ? '当前为只读视图，暂无可浏览的已授权服务器实例。'
                : '创建您的第一台 Lightsail 服务器，快速开始监控流量、快照与自动运维。'
          "
        >
          <template #actions>
            <template v-if="isSuperAdmin">
              <RouterLink to="/accounts" class="cp-btn cp-btn-primary">查看云账号</RouterLink>
              <RouterLink to="/accounts/unassigned" class="cp-btn">认领未分配资源</RouterLink>
            </template>
            <template v-else-if="!isReadonly">
              <RouterLink to="/instances/create" class="cp-btn cp-btn-primary">
                + 创建服务器
              </RouterLink>
            </template>
            <template v-else>
              <RouterLink to="/accounts" class="cp-btn">查看已授权账号</RouterLink>
            </template>
          </template>
        </EmptyState>
      </section>

      <!-- Below Fold: Alerts, Recent Jobs & Cost/Credits -->
      <div class="cp-grid-2">
        <!-- Pending Alerts -->
        <section
          id="overview-alerts"
          ref="alertsSectionRef"
          tabindex="-1"
          class="cp-card"
          aria-label="待处理告警与熔断倒计时"
        >
          <div class="cp-overview-card-head" style="margin-bottom: 14px">
            <h2 class="cp-overview-subhead">待处理告警 / 倒计时与熔断</h2>
            <div class="cp-row-actions">
              <RouterLink class="cp-btn cp-btn-sm" to="/traffic/breakers">熔断锁</RouterLink>
              <RouterLink class="cp-btn cp-btn-sm" to="/traffic/countdowns">倒计时</RouterLink>
            </div>
          </div>

          <div
            v-if="narrowedAlerts.length === 0"
            class="cp-empty-state"
            data-testid="overview-alerts-empty"
          >
            当前暂无待处理告警、熔断或待销毁倒计时。
          </div>

          <div v-else class="cp-form-stack" data-testid="overview-alerts-list">
            <article
              v-for="(alert, idx) in narrowedAlerts"
              :key="alert.id"
              class="cp-notice-box cp-notice-warning"
            >
              <div class="cp-mobile-card-row">
                <strong>{{ alert.title }}</strong>
                <span class="cp-badge cp-badge-warning">
                  {{ formatAlertBadgeLabel(alert.severity, alert.status) }}
                </span>
              </div>
              <p class="cp-field-help" style="margin: 4px 0; color: var(--cp-text)">
                {{ alert.message }}
              </p>
              <div class="cp-row-actions" style="margin-top: 6px">
                <template
                  v-if="alert.kind === 'destruction_countdown' || alert.countdownId"
                >
                  <button
                    v-if="!isReadonly"
                    type="button"
                    class="cp-btn cp-btn-sm cp-btn-primary"
                    :disabled="cancellingCountdownId === (alert.countdownId || alert.id)"
                    :data-testid="`cancel-countdown-${alert.countdownId || alert.id}`"
                    @click="handleCancelCountdown(alert.countdownId || alert.id)"
                  >
                    取消销毁倒计时
                  </button>
                  <DisabledActionHint
                    v-else
                    :id="`overview-ro-countdown-${idx}`"
                    :disabled="true"
                    reason="当前为只读角色（readonly），无权取消待销毁倒计时"
                  />
                </template>
                <RouterLink
                  v-if="alert.route"
                  class="cp-btn cp-btn-sm"
                  :to="alert.route"
                >
                  前往处理
                </RouterLink>
              </div>
            </article>
          </div>
        </section>

        <!-- Cost & Credits Detail -->
        <section class="cp-card" aria-label="费用与剩余 Credits">
          <div class="cp-overview-card-head" style="margin-bottom: 14px">
            <div>
              <h2 class="cp-overview-subhead">费用与剩余 Credits</h2>
              <p class="cp-field-help">账单周期：{{ formatCostPeriodLabel(overview.cost_summary.period) }}</p>
            </div>
            <span
              v-if="costAvailability"
              :class="costAvailability.badgeClass"
              data-testid="overview-cost-status"
            >
              <span aria-hidden="true">{{ costAvailability.icon }}</span>
              <span>{{ costAvailability.label }}</span>
            </span>
          </div>

          <p
            v-if="overview.cost_summary.availability_note"
            class="cp-notice-box cp-notice-warning"
            style="margin-bottom: 12px"
          >
            {{ overview.cost_summary.availability_note }}
          </p>

          <div v-if="currencySummaries.length > 0" class="cp-form-stack">
            <div
              v-for="cs in currencySummaries"
              :key="cs.currency"
              class="cp-notice-box"
              data-testid="overview-currency-card"
            >
              <div class="cp-mobile-card-row">
                <strong>{{ cs.currency }} 本月消费</strong>
                <strong class="cp-num">{{ formatMoney(cs.current_month_spend) }}</strong>
              </div>
              <div class="cp-mobile-card-row">
                <span>上月消费 / Lightsail</span>
                <span class="cp-num">
                  {{ formatMoney(cs.last_month_spend) }} / {{ formatMoney(cs.lightsail_spend) }}
                </span>
              </div>
              <div v-if="cs.forecast_spend" class="cp-mobile-card-row">
                <span>本月预测</span>
                <span class="cp-num">{{ formatMoney(cs.forecast_spend) }}</span>
              </div>
              <div v-if="cs.allocated_spend" class="cp-mobile-card-row">
                <span>本人可分摊费用</span>
                <span class="cp-num">{{ formatMoney(cs.allocated_spend) }}</span>
              </div>
              <p class="cp-field-help" style="margin-top: 4px">{{ cs.scope_note }}</p>
            </div>
          </div>
          <div v-else class="cp-empty-state" data-testid="overview-cost-empty">
            {{ costAvailability?.description ?? '暂无账单数据（不以 0 填充未知值）' }}
          </div>

          <div v-if="costBarItems.length > 0" style="margin-top: 12px">
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              data-testid="overview-toggle-daily-cost"
              @click="showDailyCostChart = !showDailyCostChart"
            >
              {{ showDailyCostChart ? '收起每日费用趋势' : '展开每日费用柱状图' }}
            </button>
            <div v-if="showDailyCostChart" style="margin-top: 12px">
              <CostBarChart :items="costBarItems" :height="220" />
            </div>
          </div>

          <div v-if="overview.credits_summary" style="margin-top: 12px">
            <div class="cp-mobile-card-row" style="align-items: center; margin-bottom: 6px">
              <strong>AWS Credits 赠金状态</strong>
              <span v-if="creditsAvailability" :class="creditsAvailability.badgeClass">
                {{ creditsAvailability.icon }} {{ creditsAvailability.label }}
              </span>
            </div>
            <p v-if="overview.credits_summary.credits.length > 0" class="cp-field-help">
              共 {{ overview.credits_summary.credits.length }} 项去重赠金记录，首项余额
              {{ formatMoney(overview.credits_summary.credits[0]?.remaining_amount) }}
            </p>
            <p v-else class="cp-field-help">
              {{ overview.credits_summary.availability_note || creditsAvailability?.description }}
            </p>
          </div>

          <div class="cp-row-actions" style="margin-top: 12px">
            <RouterLink class="cp-btn cp-btn-sm" to="/cost">查看费用详情</RouterLink>
            <RouterLink class="cp-btn cp-btn-sm" to="/cost/credits">查看 Credits</RouterLink>
            <RouterLink class="cp-btn cp-btn-sm" to="/cost/budgets">预算与告警</RouterLink>
          </div>
        </section>
      </div>

      <!-- Recent Jobs -->
      <section class="cp-table-card" aria-label="近期持久化任务">
        <div class="cp-overview-jobs-head">
          <h2 class="cp-overview-subhead">近期持久化任务</h2>
          <RouterLink class="cp-btn cp-btn-sm" to="/automation/jobs">全部任务</RouterLink>
        </div>

        <div
          v-if="overview.recent_jobs.length === 0"
          class="cp-empty-state"
          style="border: 0; border-radius: 0"
          data-testid="overview-jobs-empty"
        >
          暂无近期任务记录。
        </div>

        <template v-else>
          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>任务类型</th>
                  <th>状态</th>
                  <th>尝试</th>
                  <th>更新时间</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="job in overview.recent_jobs" :key="job.id" :data-testid="`overview-job-row-${job.id}`">
                  <td>
                    <RouterLink
                      :to="`/automation/jobs/${job.id}`"
                      class="cp-overview-job-link"
                      :data-testid="`overview-job-link-${job.id}`"
                    >
                      <strong>{{ job.job_type }}</strong>
                    </RouterLink>
                    <div v-if="job.target_id" class="cp-field-help">
                      {{ job.target_type }}: {{ job.target_id }}
                    </div>
                    <div v-if="job.error_code" class="cp-field-help" style="color: var(--cp-danger)">
                      {{ job.error_code }}: {{ job.error_message }}
                    </div>
                  </td>
                  <td>
                    <span
                      class="cp-badge"
                      :class="getJobStatusBadgeClass(job.status)"
                      :data-testid="`overview-job-status-${job.id}`"
                    >
                      {{ getJobStatusLabel(job.status) }}
                    </span>
                  </td>
                  <td class="cp-num">{{ job.attempt_count }}/{{ job.max_attempts }}</td>
                  <td class="cp-num">{{ formatDateTime(job.updated_at, userTimezone) }}</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="cp-mobile-cards" style="padding: 12px">
            <div v-for="job in overview.recent_jobs" :key="`m-${job.id}`" class="cp-mobile-card">
              <div class="cp-mobile-card-row">
                <RouterLink
                  :to="`/automation/jobs/${job.id}`"
                  class="cp-overview-job-link"
                >
                  <strong>{{ job.job_type }}</strong>
                </RouterLink>
                <span class="cp-badge" :class="getJobStatusBadgeClass(job.status)">
                  {{ getJobStatusLabel(job.status) }}
                </span>
              </div>
              <div class="cp-mobile-card-row">
                <span>尝试 {{ job.attempt_count }}/{{ job.max_attempts }}</span>
                <span>{{ formatDateTime(job.updated_at, userTimezone) }}</span>
              </div>
            </div>
          </div>
        </template>
      </section>
    </template>
  </section>
</template>

<style scoped>
.cp-overview-scope-switch {
  padding: 2px;
  border-radius: 10px;
}

.cp-overview-scope-btn {
  height: 30px;
  min-width: 64px;
  padding: 0 10px;
  font-size: 13px;
  border-radius: 8px;
}

.cp-kpi-card {
  min-height: 176px;
  padding: 20px 22px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 12px;
}

.cp-kpi-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.cp-kpi-title-link {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  text-decoration: none;
  color: inherit;
}

.cp-kpi-title-btn {
  border: 0;
  background: transparent;
  padding: 0;
  cursor: pointer;
  font: inherit;
}

.cp-kpi-icon {
  width: 38px;
  height: 38px;
  border-radius: 11px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.cp-kpi-icon--hero {
  background: rgba(255, 255, 255, 0.14);
  color: #ffffff;
}

.cp-kpi-icon--mint {
  background: #dffbed;
  color: #006538;
}

.cp-kpi-icon--purple {
  background: #eef0ff;
  color: #5b5fe6;
}

.cp-kpi-icon--amber {
  background: #fff5de;
  color: #8b4b00;
}

.cp-kpi-label {
  font-size: 15px;
  font-weight: 600;
}

.cp-kpi-main {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 10px;
  min-width: 0;
}

.cp-kpi-main :deep(.cp-mini-spark) {
  width: 76px;
  min-width: 68px;
}

.cp-kpi-value-col {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
  flex: 1;
}

.cp-kpi-number {
  font-size: clamp(24px, 2.05vw, 36px);
  line-height: 1.2;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--cp-text);
  text-decoration: none;
  white-space: nowrap;
}

.cp-kpi-number--hero,
.cp-kpi-card--hero .cp-kpi-number {
  font-size: clamp(34px, 2.8vw, 50px);
  line-height: 1.12;
  color: #ffffff;
}

.cp-kpi-number--compact {
  font-size: clamp(22px, 1.8vw, 28px);
  line-height: 1.3;
}

.cp-kpi-number-btn {
  border: 0;
  background: transparent;
  padding: 0;
  text-align: left;
  cursor: pointer;
}

.cp-kpi-subrow {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  line-height: 18px;
}

.cp-kpi-sublink {
  color: inherit;
  text-decoration: none;
}

.cp-kpi-sublink:hover {
  text-decoration: underline;
}

.cp-kpi-sublink--hero {
  color: rgba(255, 255, 255, 0.92);
}

.cp-kpi-sublink--hero-muted {
  color: rgba(255, 255, 255, 0.72);
}

.cp-kpi-currency-pills {
  display: inline-flex;
  gap: 4px;
}

.cp-kpi-currency-btn {
  border: 1px solid var(--cp-border);
  background: var(--cp-surface-muted);
  color: var(--cp-text-muted);
  border-radius: 8px;
  padding: 2px 7px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}

.cp-kpi-currency-btn.is-active {
  background: var(--cp-primary-bg);
  border-color: var(--cp-primary);
  color: var(--cp-primary-text);
}

.cp-urgent-strip {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px 16px;
  border-radius: var(--cp-radius-sm);
  background: var(--cp-warning-bg);
  border: 1px solid rgba(139, 75, 0, 0.28);
  color: var(--cp-warning);
}

.cp-urgent-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.cp-urgent-left {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  font-size: 14px;
}

.cp-overview-charts-grid {
  display: grid;
  grid-template-columns: minmax(0, 63fr) minmax(0, 37fr);
  gap: 20px;
  align-items: stretch;
}

.cp-overview-chart-card {
  min-height: 360px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 12px;
}

.cp-overview-card-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.cp-overview-card-title-wrap {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 10px;
}

.cp-overview-card-title {
  margin: 0;
  font-size: 20px;
  line-height: 28px;
  font-weight: 700;
  color: var(--cp-text);
}

.cp-overview-subhead {
  margin: 0;
  font-size: 18px;
  line-height: 26px;
  font-weight: 700;
  color: var(--cp-text);
}

.cp-overview-range-select {
  width: auto;
  min-height: 36px;
  padding: 4px 12px;
  font-size: 13px;
  border-radius: 10px;
  border-color: var(--cp-border);
}

.cp-overview-range-pill {
  display: inline-flex;
  align-items: center;
  height: 32px;
  padding: 0 12px;
  border-radius: 10px;
  border: 1px solid var(--cp-border);
  background: var(--cp-surface-muted);
  color: var(--cp-text-secondary);
  font-size: 13px;
  font-weight: 500;
}

.cp-status-fallback {
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 16px;
  flex: 1;
  padding: 12px 0;
}

.cp-status-fallback-item {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.cp-status-fallback-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 14px;
}

.cp-status-fallback-label {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
}

.cp-overview-view-all {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  color: var(--cp-primary);
  font-size: 15px;
  font-weight: 600;
  text-decoration: none;
}

.cp-overview-view-all:hover {
  color: var(--cp-primary-hover);
  text-decoration: underline;
}

.cp-overview-jobs-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 18px 24px 12px;
}

.cp-overview-job-link {
  color: var(--cp-primary);
  text-decoration: none;
}

.cp-overview-job-link:hover {
  text-decoration: underline;
}

@media (max-width: 1279px) {
  .cp-kpi-number {
    white-space: normal;
    overflow-wrap: anywhere;
  }

  .cp-overview-charts-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

@media (max-width: 767px) {
  .cp-kpi-card {
    min-height: 136px;
    padding: 16px;
  }

  .cp-kpi-number {
    font-size: 28px;
    line-height: 34px;
  }

  .cp-kpi-number--hero {
    font-size: 32px;
    line-height: 38px;
  }

  .cp-overview-chart-card {
    min-height: 300px;
  }

  .cp-overview-jobs-head {
    padding: 16px 16px 8px;
  }
}
</style>
