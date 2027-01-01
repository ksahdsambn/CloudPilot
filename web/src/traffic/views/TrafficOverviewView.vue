<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { loadECharts } from '@/charts/echarts'
import { announceStatus, subscribeSseEvents, useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import TrafficSubnav from '../components/TrafficSubnav.vue'
import { trafficApi } from '../api'
import {
  BUCKET_STATUS_META,
  COMPLETENESS_META,
  QUOTA_SOURCE_META,
  currentUtcMonth,
  formatBpsPercent,
  formatBytesDecimal,
  formatBytesDual,
  formatUtcDateTime,
  getRegionalAllowanceInfo,
} from '../helpers'
import '../traffic.css'

type PresetRange = 'this_month' | 'last_24h' | 'last_30d' | 'custom'
type Granularity = '300s' | 'hourly' | 'daily'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)
const isReadonly = computed(() => auth.isReadonly.value)

const loading = ref(true)
const detailLoading = ref(false)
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
const customStart = ref<string>('')
const customEnd = ref<string>('')

const instanceSummary = ref<ApiSchemas['InstanceTrafficSummary'] | null>(null)
const buckets = ref<ApiSchemas['TrafficBucket'][]>([])
const activeBreakersCount = ref(0)
const activeCountdownsCount = ref(0)

// ECharts instance management
const chartEl = ref<HTMLDivElement | null>(null)
const chartReady = ref(false)
let chartInstance: {
  setOption: (opt: Record<string, unknown>, notMerge?: boolean) => void
  resize: () => void
  dispose: () => void
} | null = null
let unsubscribeSse: (() => void) | null = null

const selectedInstance = computed(
  () => instances.value.find((i) => i.id === selectedInstanceId.value) ?? null,
)

const instanceUtilizationPct = computed(() => {
  const s = instanceSummary.value
  if (!s || !s.quota_bytes || s.quota_bytes <= 0) return null
  if (typeof s.utilization_basis_points === 'number') {
    return Math.min(100, Math.max(0, s.utilization_basis_points / 100))
  }
  return Math.min(100, Math.max(0, (s.total_bytes / s.quota_bytes) * 100))
})

const userUtilizationPct = computed(() => {
  const u = userSummary.value
  if (!u || !u.budget_bytes || u.budget_bytes <= 0) return null
  return Math.min(100, Math.max(0, (u.total_bytes / u.budget_bytes) * 100))
})

const hasStaleOrGapWarning = computed(() => {
  const s = instanceSummary.value
  if (!s) return false
  return s.stale || (s.gap_count ?? 0) > 0 || s.completeness !== 'complete'
})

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

async function renderChart() {
  if (!chartEl.value) return
  try {
    const echarts = await loadECharts()
    if (!chartInstance && chartEl.value) {
      chartInstance = echarts.init(chartEl.value)
    }
    if (!chartInstance) return

    const sorted = [...buckets.value].sort((a, b) =>
      a.bucket_start.localeCompare(b.bucket_start),
    )
    const labels = sorted.map((b) => formatUtcDateTime(b.bucket_start).replace(' UTC', ''))
    const inSeries = sorted.map((b) =>
      b.status === 'missing' || b.status === 'negative_anomaly' ? null : b.network_in_bytes,
    )
    const outSeries = sorted.map((b) =>
      b.status === 'missing' || b.status === 'negative_anomaly' ? null : b.network_out_bytes,
    )
    const totalSeries = sorted.map((b) =>
      b.status === 'missing' || b.status === 'negative_anomaly' ? null : b.total_bytes,
    )

    // Build linear forecast projection from valid total points
    const validTotals = totalSeries.filter((v): v is number => typeof v === 'number' && v >= 0)
    const avgPerBucket =
      validTotals.length > 0
        ? validTotals.reduce((acc, n) => acc + n, 0) / validTotals.length
        : 0

    const forecastLabels = [...labels]
    const forecastSeries: Array<number | null> = totalSeries.map(() => null)
    if (sorted.length > 0 && validTotals.length > 0) {
      const lastIdx = sorted.length - 1
      const lastValid = totalSeries[lastIdx]
      forecastSeries[lastIdx] = typeof lastValid === 'number' ? lastValid : Math.round(avgPerBucket)
      const lastEndMs = Date.parse(sorted[lastIdx]!.bucket_end)
      const stepMs = (sorted[lastIdx]!.granularity_seconds || 3600) * 1000
      for (let i = 1; i <= 4; i++) {
        const nextIso = Number.isFinite(lastEndMs)
          ? new Date(lastEndMs + (i - 1) * stepMs).toISOString().replace('T', ' ').slice(0, 16)
          : `+${i}`
        forecastLabels.push(`${nextIso} (预测)`)
        inSeries.push(null)
        outSeries.push(null)
        totalSeries.push(null)
        forecastSeries.push(Math.round(avgPerBucket))
      }
    }

    const markLineData: Record<string, unknown>[] = []
    if (instanceSummary.value?.quota_bytes && sorted.length > 0) {
      const bucketCapacityHint = Math.round(
        instanceSummary.value.quota_bytes / Math.max(1, sorted.length),
      )
      if (bucketCapacityHint > 0) {
        markLineData.push({
          yAxis: bucketCapacityHint,
          name: '均摊周期配额线',
        })
      }
    }

    chartInstance.setOption(
      {
        tooltip: {
          trigger: 'axis',
          valueFormatter: (val: unknown) =>
            typeof val === 'number' ? formatBytesDecimal(val) : '缺口 / 无数据',
        },
        legend: {
          data: ['入站 (NetworkIn)', '出站 (NetworkOut)', '双向控制合计', '趋势预测'],
        },
        grid: { left: 64, right: 24, top: 40, bottom: 56 },
        dataZoom: [{ type: 'inside' }, { type: 'slider', height: 18, bottom: 8 }],
        xAxis: {
          type: 'category',
          data: forecastLabels,
          axisLabel: { fontSize: 11 },
        },
        yAxis: {
          type: 'value',
          axisLabel: {
            formatter: (val: number) => formatBytesDecimal(val),
          },
        },
        series: [
          {
            name: '入站 (NetworkIn)',
            type: 'bar',
            stack: 'io',
            data: inSeries,
            itemStyle: { color: '#2563eb' },
          },
          {
            name: '出站 (NetworkOut)',
            type: 'bar',
            stack: 'io',
            data: outSeries,
            itemStyle: { color: '#0ea5e9' },
          },
          {
            name: '双向控制合计',
            type: 'line',
            smooth: false,
            connectNulls: false,
            data: totalSeries,
            itemStyle: { color: '#0f172a' },
            markLine: markLineData.length > 0 ? { data: markLineData } : undefined,
          },
          {
            name: '趋势预测',
            type: 'line',
            smooth: true,
            connectNulls: false,
            lineStyle: { type: 'dashed', color: '#d97706' },
            itemStyle: { color: '#d97706' },
            data: forecastSeries,
          },
        ],
      },
      true,
    )
    chartReady.value = true
  } catch {
    chartReady.value = false
  }
}

async function loadOverviewData() {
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

    overview.value = ovRes
    instances.value = instRes.items
    userSummary.value = meSumRes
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
        'waiting_manual_verification',
        'unknown_outcome_reconciling',
      ].includes(c.status),
    ).length

    if (isAdmin.value) {
      const [poolRes, userRes] = await Promise.all([
        trafficApi.listSharedPools({ limit: 20, period: periodInput.value }),
        trafficApi.listUsers({ limit: 100 }),
      ])
      pools.value = poolRes.items
      users.value = userRes.items
    } else {
      pools.value = []
      users.value = []
    }

    if (!selectedInstanceId.value && instRes.items.length > 0) {
      selectedInstanceId.value = instRes.items[0]!.id
    }
    updatedAt.value = new Date().toISOString()

    if (selectedInstanceId.value) {
      await loadInstanceTraffic()
    }
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function loadUserSummary() {
  localError.value = null
  try {
    if (selectedUserId.value === 'me' || !isAdmin.value) {
      userSummary.value = await trafficApi.getMyTrafficSummary(periodInput.value)
    } else {
      userSummary.value = await trafficApi.getUserTrafficSummary(
        selectedUserId.value,
        periodInput.value,
      )
    }
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function loadInstanceTraffic() {
  if (!selectedInstanceId.value) {
    instanceSummary.value = null
    buckets.value = []
    return
  }
  detailLoading.value = true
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
    instanceSummary.value = sumRes
    buckets.value = bucketRes.items
    updatedAt.value = sumRes.last_collected_at ?? new Date().toISOString()
    await nextTick()
    await renderChart()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    detailLoading.value = false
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
      a.download = `traffic-${selectedInstanceId.value}.${format}`
      a.click()
      URL.revokeObjectURL?.(url)
    }
    actionFeedback.value = `已导出实例 ${selectedInstanceId.value} 流量明细 (${format.toUpperCase()})`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    exporting.value = false
  }
}

function handleResize() {
  chartInstance?.resize()
}

watch([selectedInstanceId, preset, granularity], () => {
  if (selectedInstanceId.value && preset.value !== 'custom') {
    void loadInstanceTraffic()
  }
})

watch([selectedUserId, periodInput], () => {
  void loadUserSummary()
})

onMounted(() => {
  void loadOverviewData()
  if (typeof window !== 'undefined') {
    window.addEventListener('resize', handleResize)
  }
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
  if (typeof window !== 'undefined') {
    window.removeEventListener('resize', handleResize)
  }
  unsubscribeSse?.()
  chartInstance?.dispose()
  chartInstance = null
})
</script>

<template>
  <section class="cp-traffic-page" aria-labelledby="traffic-overview-heading">
    <div class="cp-traffic-header">
      <div class="cp-traffic-title-group">
        <span class="cp-badge cp-badge-primary">NET-01 / NET-02 三级流量账本</span>
        <h1 id="traffic-overview-heading">流量监控总览与趋势预测</h1>
        <p class="cp-traffic-subtitle">
          按全局/共享池、用户配额、单实例三级账本展示 UTC 流量，支持 300s/小时/日非重叠汇总、缺口断线标注与趋势预测。
        </p>
      </div>
      <div class="cp-traffic-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="最近同步" />
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          :disabled="loading"
          data-testid="reload-traffic-btn"
          @click="loadOverviewData"
        >
          重新加载
        </button>
      </div>
    </div>

    <TrafficSubnav />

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
      <strong>控制口径说明（NET-01）：</strong>
      面板控制用量为同一统计区间所有网卡 <code>NetworkIn + NetworkOut</code> 字节之和（含可能不计费流量），
      默认以此口径进行保护；该数值<strong>非 AWS 实时精确账单</strong>，与服务商账单及区域套餐余额分别展示。
    </div>

    <!-- Active Alerts / Breakers / Countdowns Summary -->
    <div class="cp-grid-4">
      <div class="cp-card cp-metric-card" data-testid="summary-global-card">
        <span class="cp-metric-label">
          {{ isAdmin ? '全局 / 视角总用量' : '我的全局汇总用量' }}
        </span>
        <strong class="cp-metric-value">
          {{
            overview
              ? formatBytesDecimal(overview.traffic_summary.total_used_bytes)
              : '—'
          }}
        </strong>
        <span class="cp-metric-meta">
          额度：{{
            overview && overview.traffic_summary.total_quota_bytes !== null
              ? formatBytesDecimal(overview.traffic_summary.total_quota_bytes)
              : '未固定 / 未知'
          }}
        </span>
      </div>

      <div class="cp-card cp-metric-card" data-testid="summary-pools-card">
        <span class="cp-metric-label">
          {{ isAdmin ? 'AWS 共享流量池' : '归属用户月度账本' }}
        </span>
        <strong class="cp-metric-value">
          {{
            isAdmin
              ? `${pools.length} 个活跃池`
              : userSummary
                ? formatBytesDecimal(userSummary.total_bytes)
                : '—'
          }}
        </strong>
        <span class="cp-metric-meta">
          <RouterLink v-if="isAdmin" to="/traffic/pools">查看共享流量池账本 →</RouterLink>
          <span v-else>账期：{{ userSummary?.period ?? periodInput }}</span>
        </span>
      </div>

      <div class="cp-card cp-metric-card" data-testid="summary-breakers-card">
        <span class="cp-metric-label">活跃熔断锁</span>
        <strong class="cp-metric-value">{{ activeBreakersCount }}</strong>
        <span class="cp-metric-meta">
          <RouterLink to="/traffic/breakers">进入熔断锁管理 →</RouterLink>
        </span>
      </div>

      <div class="cp-card cp-metric-card" data-testid="summary-countdowns-card">
        <span class="cp-metric-label">待销毁倒计时 / 告警</span>
        <strong class="cp-metric-value">{{ activeCountdownsCount }}</strong>
        <span class="cp-metric-meta">
          <RouterLink to="/traffic/countdowns">进入倒计时中心 →</RouterLink>
        </span>
      </div>
    </div>

    <!-- Level 1 (Admin Pools) & Level 2 (User Summary) -->
    <div class="cp-grid-2">
      <div class="cp-card" data-testid="user-ledger-card">
        <div class="cp-traffic-header">
          <div>
            <h2 style="margin: 0; font-size: 16px">二级账本：用户配额汇总（UTC 月）</h2>
            <p class="cp-field-help">按使用时归属与账期跨实例汇总，仅展示授权范围内的用量。</p>
          </div>
          <div class="cp-row-actions">
            <input
              v-model="periodInput"
              type="month"
              class="cp-input"
              aria-label="选择 UTC 账期月份"
              style="width: 145px"
            />
            <select
              v-if="isAdmin && users.length > 0"
              v-model="selectedUserId"
              class="cp-select"
              aria-label="选择查看用户"
              style="width: 160px"
              data-testid="user-summary-select"
            >
              <option value="me">当前登录用户</option>
              <option v-for="u in users" :key="u.id" :value="u.id">
                {{ u.display_name || u.username }} ({{ u.role }})
              </option>
            </select>
          </div>
        </div>

        <div v-if="loading" style="margin-top: 12px">
          <div class="cp-skeleton-line" style="width: 70%; margin-bottom: 8px" />
          <div class="cp-skeleton-line" style="width: 50%" />
        </div>
        <div v-else-if="userSummary" class="cp-form-stack" style="margin-top: 12px">
          <div class="cp-row-actions">
            <span class="cp-badge">账期：{{ userSummary.period }}</span>
            <span :class="COMPLETENESS_META[userSummary.completeness].badgeClass">
              {{ COMPLETENESS_META[userSummary.completeness].label }}
            </span>
          </div>
          <div>
            <strong>已用：</strong>{{ formatBytesDual(userSummary.total_bytes) }}
            <span v-if="userSummary.budget_bytes !== null">
              / 预算上限：{{ formatBytesDual(userSummary.budget_bytes) }}
            </span>
            <span v-else> / 个人预算未限制</span>
          </div>
          <div v-if="userUtilizationPct !== null" class="cp-progress-track" aria-label="用户流量预算进度">
            <div
              class="cp-progress-fill"
              :class="{ warn: userUtilizationPct >= 80, danger: userUtilizationPct >= 95 }"
              :style="{ width: `${userUtilizationPct}%` }"
            />
          </div>
          <div class="cp-field-help">
            剩余预算：{{
              userSummary.remaining_bytes !== undefined && userSummary.remaining_bytes !== null
                ? formatBytesDual(userSummary.remaining_bytes)
                : '按实际套餐或未配置上限'
            }}
          </div>
        </div>
      </div>

      <div v-if="isAdmin" class="cp-card" data-testid="admin-pools-summary-card">
        <div class="cp-traffic-header">
          <div>
            <h2 style="margin: 0; font-size: 16px">一级账本：AWS 共享流量池摘要</h2>
            <p class="cp-field-help">按 AWS Account ID、区域、等价套餐组与 UTC 月份聚合。</p>
          </div>
          <RouterLink to="/traffic/pools" class="cp-btn cp-btn-sm">全部池详情</RouterLink>
        </div>
        <div v-if="pools.length === 0" class="cp-empty-state">暂无共享流量池账本数据</div>
        <div v-else class="cp-form-stack" style="margin-top: 12px">
          <div
            v-for="pool in pools.slice(0, 3)"
            :key="pool.id"
            class="cp-notice-box"
          >
            <div class="cp-row-actions" style="justify-content: space-between">
              <RouterLink :to="`/traffic/pools/${pool.id}`" style="font-weight: 600">
                {{ pool.account_alias || pool.account_id }} · {{ pool.region }} · {{ pool.bundle_equivalence_group }}
              </RouterLink>
              <span :class="getRegionalAllowanceInfo(pool.region).badgeClass">
                {{ getRegionalAllowanceInfo(pool.region).badgeLabel }}
              </span>
            </div>
            <div class="cp-field-help" style="margin-top: 4px">
              已用 {{ formatBytesDecimal(pool.used_bytes) }} / 并存额度 {{ formatBytesDecimal(pool.total_allowance_bytes) }}
              （剩余 {{ formatBytesDecimal(pool.remaining_bytes) }}）
            </div>
          </div>
        </div>
      </div>

      <div v-else class="cp-card" data-testid="non-admin-pool-note">
        <h2 style="margin: 0; font-size: 16px">三级账本边界说明</h2>
        <p class="cp-field-help" style="margin-top: 8px">
          当前角色为 <strong>{{ auth.role.value }}</strong>，仅可查看本人名下实例与个人汇总流量。
          AWS 账户级共享流量池及跨用户账本仅超级管理员可访问。
        </p>
        <div class="cp-row-actions" style="margin-top: 12px">
          <RouterLink to="/traffic/rules" class="cp-btn cp-btn-sm">配置本人流量策略</RouterLink>
          <RouterLink to="/traffic/breakers" class="cp-btn cp-btn-sm">查看熔断锁</RouterLink>
        </div>
      </div>
    </div>

    <!-- Level 3: Instance Traffic, Chart, Freshness, Buckets -->
    <div class="cp-card" data-testid="instance-traffic-section">
      <div class="cp-traffic-header">
        <div>
          <h2 style="margin: 0; font-size: 16px">三级账本：单实例流量趋势与预测曲线</h2>
          <p class="cp-field-help">
            入站 + 出站双向控制总量；缺口 (`missing`) 与负数异常 (`negative_anomaly`) 断线处理，严禁补零。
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
                data-testid="manual-refresh-btn"
                @click="handleManualRefresh"
              >
                {{ refreshing ? '刷新采集中...' : '手动刷新采集' }}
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
            导出 CSV
          </button>
          <button
            type="button"
            class="cp-btn cp-btn-sm"
            :disabled="!selectedInstanceId || exporting"
            data-testid="export-json-btn"
            @click="handleExport('json')"
          >
            导出 JSON
          </button>
        </div>
      </div>

      <div class="cp-filter-bar" style="margin-top: 12px">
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

      <div v-if="instances.length === 0 && !loading" class="cp-empty-state">
        暂无纳管实例。{{ isAdmin ? '请先在云账号同步或创建服务器。' : '请联系管理员授权或创建服务器。' }}
      </div>

      <template v-else-if="instanceSummary">
        <div
          v-if="hasStaleOrGapWarning"
          class="cp-notice-box cp-notice-warning"
          style="margin-top: 12px"
          role="status"
          data-testid="stale-gap-warning"
        >
          <strong>数据完整性提醒：</strong>
          <span v-if="instanceSummary.stale">指标已超过 15 分钟未更新（stale=true），已暂停依赖额度的百分比自动策略；</span>
          <span v-if="(instanceSummary.gap_count ?? 0) > 0">
            存在 {{ instanceSummary.gap_count }} 个缺口桶（图表中已断开显示，未按 0 填充，不解除熔断锁）；
          </span>
          <span>完整度状态：{{ COMPLETENESS_META[instanceSummary.completeness].label }}。</span>
        </div>

        <div class="cp-grid-4" style="margin-top: 12px">
          <div class="cp-notice-box">
            <div class="cp-metric-label">入站 (NetworkIn)</div>
            <strong>{{ formatBytesDual(instanceSummary.network_in_bytes) }}</strong>
          </div>
          <div class="cp-notice-box">
            <div class="cp-metric-label">出站 (NetworkOut)</div>
            <strong>{{ formatBytesDual(instanceSummary.network_out_bytes) }}</strong>
          </div>
          <div class="cp-notice-box">
            <div class="cp-metric-label">控制合计 (In + Out)</div>
            <strong>{{ formatBytesDual(instanceSummary.total_bytes) }}</strong>
          </div>
          <div class="cp-notice-box">
            <div class="cp-metric-label">
              套餐额度 / 使用率
              <span v-if="selectedInstance" :class="getRegionalAllowanceInfo(selectedInstance.region).badgeClass" style="margin-left: 4px">
                {{ getRegionalAllowanceInfo(selectedInstance.region).badgeLabel }}
              </span>
            </div>
            <strong>
              {{
                instanceSummary.quota_bytes !== null
                  ? `${formatBytesDecimal(instanceSummary.quota_bytes)} (${formatBpsPercent(instanceSummary.utilization_basis_points)})`
                  : '额度未知（仅计字节）'
              }}
            </strong>
          </div>
        </div>

        <div class="cp-row-actions" style="margin-top: 10px">
          <span :class="COMPLETENESS_META[instanceSummary.completeness].badgeClass">
            {{ COMPLETENESS_META[instanceSummary.completeness].label }}
          </span>
          <span class="cp-badge">
            额度来源：{{ QUOTA_SOURCE_META[instanceSummary.quota_source] }}
          </span>
          <span class="cp-field-help">
            覆盖截止：{{ formatUtcDateTime(instanceSummary.coverage_end_at ?? instanceSummary.period_end) }}
            · 上次采集：{{ formatUtcDateTime(instanceSummary.last_collected_at) }}
            · 下次采集：{{ formatUtcDateTime(instanceSummary.next_collection_at) }}
          </span>
        </div>

        <div v-if="instanceUtilizationPct !== null" class="cp-progress-track" style="margin-top: 10px">
          <div
            class="cp-progress-fill"
            :class="{ warn: instanceUtilizationPct >= 85, danger: instanceUtilizationPct >= 95 }"
            :style="{ width: `${instanceUtilizationPct}%` }"
          />
        </div>

        <div
          ref="chartEl"
          class="cp-traffic-chart"
          style="margin-top: 12px"
          :data-chart-ready="chartReady"
          data-testid="traffic-echarts-container"
          aria-label="实例流量趋势与预测曲线图表"
        />

        <!-- Bucket details table + mobile cards -->
        <div class="cp-table-wrap" style="margin-top: 14px">
          <table class="cp-table">
            <thead>
              <tr>
                <th>时间桶 [start, end)</th>
                <th>粒度</th>
                <th>入站</th>
                <th>出站</th>
                <th>合计</th>
                <th>质量状态</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="b in buckets" :key="b.bucket_start">
                <td>
                  {{ formatUtcDateTime(b.bucket_start) }} ~ {{ formatUtcDateTime(b.bucket_end) }}
                </td>
                <td>{{ b.granularity_seconds }}s</td>
                <td>{{ formatBytesDecimal(b.network_in_bytes) }}</td>
                <td>{{ formatBytesDecimal(b.network_out_bytes) }}</td>
                <td>{{ formatBytesDecimal(b.total_bytes) }}</td>
                <td>
                  <span :class="BUCKET_STATUS_META[b.status].badgeClass">
                    {{ BUCKET_STATUS_META[b.status].label }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards" style="margin-top: 14px">
          <div v-for="b in buckets" :key="b.bucket_start" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ formatUtcDateTime(b.bucket_start) }}</strong>
              <span :class="BUCKET_STATUS_META[b.status].badgeClass">
                {{ BUCKET_STATUS_META[b.status].label }}
              </span>
            </div>
            <div class="cp-mobile-card-row">
              <span>入站 / 出站</span>
              <span>{{ formatBytesDecimal(b.network_in_bytes) }} / {{ formatBytesDecimal(b.network_out_bytes) }}</span>
            </div>
            <div class="cp-mobile-card-row">
              <span>控制合计</span>
              <strong>{{ formatBytesDecimal(b.total_bytes) }}</strong>
            </div>
          </div>
        </div>
      </template>

      <div v-else-if="detailLoading" style="margin-top: 12px">
        <div class="cp-skeleton-line" style="width: 100%; height: 220px" />
      </div>
    </div>
  </section>
</template>
