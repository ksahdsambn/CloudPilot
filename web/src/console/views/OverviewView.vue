<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import type { SseEnvelope } from '@/api/sse'
import { loadECharts } from '@/charts/echarts'
import { useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { consoleApi } from '../api'
import '../console.css'
import {
  COST_AVAILABILITY_META,
  formatBytes,
  formatDateTime,
  formatMoney,
  getAlertRecordField,
} from '../helpers'

const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const isReadonly = computed(() => auth.isReadonly.value)
const userTimezone = computed(() => auth.state.user?.timezone || 'Asia/Shanghai')

const scope = ref<'global' | 'personal'>(isSuperAdmin.value ? 'global' : 'personal')
const loading = ref(true)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const overview = ref<ApiSchemas['OverviewResponse'] | null>(null)
const cancellingCountdownId = ref<string | null>(null)

const chartTab = ref<'traffic' | 'cost'>('traffic')
const chartEl = ref<HTMLDivElement | null>(null)
const chartReady = ref(false)
let chartInstance: { setOption: (opt: unknown, notMerge?: boolean) => void; resize: () => void; dispose: () => void } | null = null
let unsubscribeSse: (() => void) | null = null
let isUnmounted = false

const trafficPercent = computed(() => {
  const sum = overview.value?.traffic_summary
  if (!sum || !sum.total_quota_bytes || sum.total_quota_bytes <= 0) return null
  return Math.min(100, Math.round((sum.total_used_bytes / sum.total_quota_bytes) * 100))
})

const costAvailability = computed(() => {
  const st = overview.value?.cost_summary.availability
  return st ? COST_AVAILABILITY_META[st] : null
})

const creditsAvailability = computed(() => {
  const st = overview.value?.credits_summary?.availability
  return st ? COST_AVAILABILITY_META[st] : null
})

async function loadOverview() {
  if (isUnmounted) return
  loading.value = true
  localError.value = null
  const requestedScope = isSuperAdmin.value ? scope.value : 'personal'
  try {
    const data = await consoleApi.getOverview(requestedScope)
    if (isUnmounted) return
    overview.value = data
    auth.markDataFresh(data.generated_at)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
    await nextTick()
    await renderChart()
  }
}

async function renderChart() {
  if (!chartEl.value || !overview.value) return
  try {
    if (!chartInstance) {
      const echarts = await loadECharts()
      if (!chartEl.value) return
      chartInstance = echarts.init(chartEl.value)
    }

    if (chartTab.value === 'traffic') {
      const rawTrend = overview.value.traffic_summary.trend ?? []
      const labels = rawTrend.map((pt, i) => String(pt.label ?? pt.date ?? pt.bucket ?? `T${i + 1}`))
      const valuesGb = rawTrend.map((pt) => {
        const bytes = Number(pt.bytes ?? pt.used_bytes ?? pt.total_bytes ?? 0)
        return Number.isFinite(bytes) ? Math.round((bytes / (1024 ** 3)) * 100) / 100 : 0
      })
      chartInstance.setOption(
        {
          tooltip: { trigger: 'axis' },
          grid: { left: 48, right: 20, top: 28, bottom: 32 },
          xAxis: { type: 'category', data: labels.length ? labels : ['暂无采样'] },
          yAxis: { type: 'value', name: 'GiB' },
          series: [
            {
              name: '已用流量 (GiB)',
              type: 'line',
              smooth: true,
              data: valuesGb.length ? valuesGb : [0],
            },
          ],
        },
        true,
      )
    } else {
      const daily = overview.value.cost_summary.daily_trend ?? []
      const labels = daily.map((d) => d.date)
      const values = daily.map((d) => {
        const scale = Number.isFinite(d.amount.scale) ? d.amount.scale : 6
        return Math.round((d.amount.amount_minor / 10 ** scale) * 100) / 100
      })
      chartInstance.setOption(
        {
          tooltip: { trigger: 'axis' },
          grid: { left: 48, right: 20, top: 28, bottom: 32 },
          xAxis: { type: 'category', data: labels.length ? labels : ['暂无账单'] },
          yAxis: { type: 'value', name: daily[0]?.amount.currency ?? 'USD' },
          series: [
            {
              name: '每日费用',
              type: 'bar',
              data: values.length ? values : [0],
            },
          ],
        },
        true,
      )
    }
    chartReady.value = true
  } catch {
    chartReady.value = false
  }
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

function handleScopeChange(nextScope: 'global' | 'personal') {
  if (!isSuperAdmin.value) return
  scope.value = nextScope
  void loadOverview()
}

watch(chartTab, () => {
  void renderChart()
})

watch(isSuperAdmin, (admin) => {
  scope.value = admin ? 'global' : 'personal'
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
  unsubscribeSse?.()
  chartInstance?.dispose()
  chartInstance = null
})
</script>

<template>
  <section class="cp-console-page" data-testid="overview-page">
    <header class="cp-console-header">
      <div class="cp-console-title-group">
        <span class="cp-badge cp-badge-primary">
          {{ isSuperAdmin ? (scope === 'global' ? '全局管理员视图' : '个人作用域视图') : '个人工作台视图' }}
        </span>
        <h1>总览仪表盘</h1>
        <p class="cp-console-subtitle">
          <template v-if="isSuperAdmin">
            聚合全局或个人服务器状态、按需加载流量与费用趋势、熔断锁、销毁倒计时及近期持久化任务。
          </template>
          <template v-else-if="isReadonly">
            只读模式：查看本人名下服务器状态、个人流量与可分摊费用、活跃告警与任务记录。
          </template>
          <template v-else>
            个人工作台：管理本人名下服务器状态、流量配额、可分摊费用、销毁倒计时取消与近期任务。
          </template>
        </p>
      </div>
      <div class="cp-console-actions">
        <DataFreshnessBadge
          v-if="overview"
          :updated-at="overview.generated_at"
          label="聚合时间"
          :timezone="userTimezone"
        />
        <div v-if="isSuperAdmin" class="cp-tabs" role="tablist" aria-label="总览数据视角">
          <button
            type="button"
            class="cp-tab-btn"
            :class="{ active: scope === 'global' }"
            role="tab"
            :aria-selected="scope === 'global'"
            data-testid="overview-scope-global"
            @click="handleScopeChange('global')"
          >
            全局总览
          </button>
          <button
            type="button"
            class="cp-tab-btn"
            :class="{ active: scope === 'personal' }"
            role="tab"
            :aria-selected="scope === 'personal'"
            data-testid="overview-scope-personal"
            @click="handleScopeChange('personal')"
          >
            个人视角
          </button>
        </div>
        <button
          type="button"
          class="cp-btn"
          :disabled="loading"
          data-testid="overview-refresh-btn"
          @click="loadOverview"
        >
          {{ loading ? '刷新中…' : '刷新总览' }}
        </button>
      </div>
    </header>

    <ErrorBanner
      :error="localError"
      :allow-retry="true"
      @retry="loadOverview"
      @dismiss="localError = null"
    />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite">
      {{ notice }}
    </div>

    <div v-if="loading && !overview" class="cp-card" aria-busy="true" data-testid="overview-loading">
      正在加载总览聚合指标…
    </div>

    <template v-else-if="overview">
      <!-- 1. Server & Breaker / Countdown Summary Cards -->
      <section aria-label="服务器与状态概览">
        <div class="cp-grid-5">
          <router-link class="cp-stat-card" to="/instances" data-testid="stat-total">
            <span class="cp-stat-label">纳管服务器总数</span>
            <span class="cp-stat-value">{{ overview.instance_counts.total }}</span>
            <span class="cp-stat-meta">点击查看实例列表</span>
          </router-link>
          <router-link class="cp-stat-card" to="/instances?state=running" data-testid="stat-running">
            <span class="cp-stat-label">运行中 (Running)</span>
            <span class="cp-stat-value" style="color: var(--cp-success)">
              {{ overview.instance_counts.running }}
            </span>
            <span class="cp-stat-meta">按运行状态筛选</span>
          </router-link>
          <router-link class="cp-stat-card" to="/instances?state=stopped" data-testid="stat-stopped">
            <span class="cp-stat-label">已停机 (Stopped)</span>
            <span class="cp-stat-value">{{ overview.instance_counts.stopped }}</span>
            <span class="cp-stat-meta">按停机状态筛选</span>
          </router-link>
          <router-link class="cp-stat-card" to="/traffic/breakers" data-testid="stat-locked">
            <span class="cp-stat-label">流量熔断锁 (Locked)</span>
            <span class="cp-stat-value" style="color: var(--cp-warning)">
              {{ overview.instance_counts.locked }}
            </span>
            <span class="cp-stat-meta">查看熔断锁与受控放行</span>
          </router-link>
          <router-link class="cp-stat-card" to="/traffic/countdowns" data-testid="stat-countdowns">
            <span class="cp-stat-label">待销毁倒计时</span>
            <span class="cp-stat-value" style="color: var(--cp-danger)">
              {{ overview.instance_counts.pending_destruction }}
            </span>
            <span class="cp-stat-meta">查看或取消倒计时</span>
          </router-link>
        </div>
      </section>

      <!-- 2. Traffic & Cost Chart + Cost/Credits Summary -->
      <div class="cp-grid-2">
        <section class="cp-card" aria-label="流量与费用趋势图">
          <div class="cp-console-header" style="margin-bottom: 10px">
            <div>
              <h2 style="margin: 0; font-size: 16px">流量与每日费用趋势</h2>
              <p class="cp-field-help">
                已用 {{ formatBytes(overview.traffic_summary.total_used_bytes) }}
                <template v-if="overview.traffic_summary.total_quota_bytes !== null && overview.traffic_summary.total_quota_bytes !== undefined">
                  / 配额 {{ formatBytes(overview.traffic_summary.total_quota_bytes) }} ({{ trafficPercent ?? 0 }}%)
                </template>
                · 控制用量非 AWS 精确账单
              </p>
            </div>
            <div class="cp-tabs" role="tablist" aria-label="图表视图切换" style="border: 0; padding: 0">
              <button
                type="button"
                class="cp-tab-btn"
                :class="{ active: chartTab === 'traffic' }"
                role="tab"
                :aria-selected="chartTab === 'traffic'"
                data-testid="chart-tab-traffic"
                @click="chartTab = 'traffic'"
              >
                流量趋势
              </button>
              <button
                type="button"
                class="cp-tab-btn"
                :class="{ active: chartTab === 'cost' }"
                role="tab"
                :aria-selected="chartTab === 'cost'"
                data-testid="chart-tab-cost"
                @click="chartTab = 'cost'"
              >
                每日费用
              </button>
            </div>
          </div>

          <div
            v-if="trafficPercent !== null"
            class="cp-progress-track"
            style="margin-bottom: 10px"
            role="progressbar"
            :aria-valuenow="trafficPercent"
            aria-valuemin="0"
            aria-valuemax="100"
          >
            <div
              class="cp-progress-fill"
              :class="{ warn: trafficPercent >= 80 && trafficPercent < 95, danger: trafficPercent >= 95 }"
              :style="{ width: `${trafficPercent}%` }"
            />
          </div>

          <div
            ref="chartEl"
            class="cp-chart-container cp-overview-chart"
            :data-chart-ready="chartReady"
            aria-label="总览流量与费用趋势图"
          />
        </section>

        <section class="cp-card" aria-label="费用与 Credits 额度">
          <div class="cp-console-header" style="margin-bottom: 10px">
            <div>
              <h2 style="margin: 0; font-size: 16px">费用与剩余 Credits</h2>
              <p class="cp-field-help">账单周期：{{ overview.cost_summary.period }}</p>
            </div>
            <span v-if="costAvailability" :class="costAvailability.badgeClass" data-testid="overview-cost-status">
              <span aria-hidden="true">{{ costAvailability.icon }}</span>
              <span>{{ costAvailability.label }}</span>
            </span>
          </div>

          <p v-if="overview.cost_summary.availability_note" class="cp-notice-box cp-notice-warning">
            {{ overview.cost_summary.availability_note }}
          </p>

          <div v-if="overview.cost_summary.currency_summaries.length > 0" class="cp-form-stack">
            <div
              v-for="cs in overview.cost_summary.currency_summaries"
              :key="cs.currency"
              class="cp-notice-box"
              data-testid="overview-currency-card"
            >
              <div class="cp-mobile-card-row">
                <strong>{{ cs.currency }} 本月消费</strong>
                <strong>{{ formatMoney(cs.current_month_spend) }}</strong>
              </div>
              <div class="cp-mobile-card-row">
                <span>上月消费 / Lightsail</span>
                <span>{{ formatMoney(cs.last_month_spend) }} / {{ formatMoney(cs.lightsail_spend) }}</span>
              </div>
              <div v-if="cs.forecast_spend" class="cp-mobile-card-row">
                <span>本月预测</span>
                <span>{{ formatMoney(cs.forecast_spend) }}</span>
              </div>
              <div v-if="cs.allocated_spend" class="cp-mobile-card-row">
                <span>本人可分摊费用</span>
                <span>{{ formatMoney(cs.allocated_spend) }}</span>
              </div>
              <p class="cp-field-help" style="margin-top: 4px">{{ cs.scope_note }}</p>
            </div>
          </div>
          <div v-else class="cp-empty-state" data-testid="overview-cost-empty">
            {{ costAvailability?.description ?? '暂无账单数据（不以 0 填充未知值）' }}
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
            <router-link class="cp-btn cp-btn-sm" to="/cost">查看费用详情</router-link>
            <router-link class="cp-btn cp-btn-sm" to="/cost/credits">查看 Credits</router-link>
            <router-link class="cp-btn cp-btn-sm" to="/cost/budgets">预算与告警</router-link>
          </div>
        </section>
      </div>

      <!-- 3. Pending Alerts & Countdowns / Breakers + Recent Jobs -->
      <div class="cp-grid-2">
        <section class="cp-card" aria-label="待处理告警与熔断倒计时">
          <div class="cp-console-header" style="margin-bottom: 10px">
            <h2 style="margin: 0; font-size: 16px">待处理告警 / 倒计时与熔断状态</h2>
            <div class="cp-row-actions">
              <router-link class="cp-btn cp-btn-sm" to="/traffic/breakers">熔断锁</router-link>
              <router-link class="cp-btn cp-btn-sm" to="/traffic/countdowns">倒计时</router-link>
            </div>
          </div>

          <div v-if="overview.pending_alerts.length === 0" class="cp-empty-state" data-testid="overview-alerts-empty">
            当前暂无待处理告警、熔断或待销毁倒计时。
          </div>

          <div v-else class="cp-form-stack" data-testid="overview-alerts-list">
            <article
              v-for="(alert, idx) in overview.pending_alerts"
              :key="getAlertRecordField(alert, 'id') || idx"
              class="cp-notice-box cp-notice-warning"
            >
              <div class="cp-mobile-card-row">
                <strong>
                  {{ getAlertRecordField(alert, 'title') || getAlertRecordField(alert, 'kind') || '系统告警' }}
                </strong>
                <span class="cp-badge cp-badge-warning">
                  {{ getAlertRecordField(alert, 'severity') || getAlertRecordField(alert, 'status') || '待处理' }}
                </span>
              </div>
              <p class="cp-field-help" style="margin: 4px 0; color: var(--cp-text)">
                {{ getAlertRecordField(alert, 'message') || getAlertRecordField(alert, 'reason') || '请及时核查对应实例或规则状态。' }}
              </p>
              <div class="cp-row-actions" style="margin-top: 6px">
                <template
                  v-if="
                    getAlertRecordField(alert, 'kind') === 'destruction_countdown' ||
                    getAlertRecordField(alert, 'countdown_id')
                  "
                >
                  <button
                    v-if="!isReadonly"
                    type="button"
                    class="cp-btn cp-btn-sm cp-btn-primary"
                    :disabled="
                      cancellingCountdownId ===
                      (getAlertRecordField(alert, 'countdown_id') || getAlertRecordField(alert, 'id'))
                    "
                    :data-testid="`cancel-countdown-${getAlertRecordField(alert, 'countdown_id') || getAlertRecordField(alert, 'id')}`"
                    @click="
                      handleCancelCountdown(
                        getAlertRecordField(alert, 'countdown_id') || getAlertRecordField(alert, 'id'),
                      )
                    "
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
                <router-link
                  v-if="getAlertRecordField(alert, 'route')"
                  class="cp-btn cp-btn-sm"
                  :to="getAlertRecordField(alert, 'route')"
                >
                  前往处理
                </router-link>
              </div>
            </article>
          </div>
        </section>

        <section class="cp-card" aria-label="近期持久化任务">
          <div class="cp-console-header" style="margin-bottom: 10px">
            <h2 style="margin: 0; font-size: 16px">近期持久化任务</h2>
            <router-link class="cp-btn cp-btn-sm" to="/automation/jobs">全部任务</router-link>
          </div>

          <div v-if="overview.recent_jobs.length === 0" class="cp-empty-state" data-testid="overview-jobs-empty">
            暂无近期任务记录。
          </div>

          <div v-else class="cp-table-wrap">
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
                <tr v-for="job in overview.recent_jobs" :key="job.id">
                  <td>
                    <strong>{{ job.job_type }}</strong>
                    <div v-if="job.target_id" class="cp-field-help">{{ job.target_type }}: {{ job.target_id }}</div>
                    <div v-if="job.error_code" class="cp-field-help" style="color: var(--cp-danger)">
                      {{ job.error_code }}: {{ job.error_message }}
                    </div>
                  </td>
                  <td>
                    <span
                      class="cp-badge"
                      :class="{
                        'cp-badge-success': job.status === 'succeeded',
                        'cp-badge-danger': job.status === 'failed' || job.status === 'unknown_outcome',
                        'cp-badge-warning': job.status === 'queued' || job.status === 'running',
                      }"
                    >
                      {{ job.status }}
                    </span>
                  </td>
                  <td>{{ job.attempt_count }}/{{ job.max_attempts }}</td>
                  <td>{{ formatDateTime(job.updated_at, userTimezone) }}</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div v-if="overview.recent_jobs.length > 0" class="cp-mobile-cards">
            <div v-for="job in overview.recent_jobs" :key="`m-${job.id}`" class="cp-mobile-card">
              <div class="cp-mobile-card-row">
                <strong>{{ job.job_type }}</strong>
                <span class="cp-badge">{{ job.status }}</span>
              </div>
              <div class="cp-mobile-card-row">
                <span>尝试 {{ job.attempt_count }}/{{ job.max_attempts }}</span>
                <span>{{ formatDateTime(job.updated_at, userTimezone) }}</span>
              </div>
            </div>
          </div>
        </section>
      </div>
    </template>
  </section>
</template>
