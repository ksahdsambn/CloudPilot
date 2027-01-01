<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { loadECharts } from '@/charts/echarts'
import { useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { consoleApi } from '../api'
import '../console.css'
import { COST_AVAILABILITY_META, formatMoney, moneyToDecimalNumber } from '../helpers'

const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const userTimezone = computed(() => auth.state.user?.timezone || 'Asia/Shanghai')

const period = ref('current_month')
const accountId = ref('')
const region = ref('')

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const summary = ref<ApiSchemas['CostSummaryResponse'] | null>(null)

const chartEl = ref<HTMLDivElement | null>(null)
const chartReady = ref(false)
let chartInstance: { setOption: (opt: unknown, notMerge?: boolean) => void; dispose: () => void } | null = null

const availabilityMeta = computed(() =>
  summary.value ? COST_AVAILABILITY_META[summary.value.availability] : null,
)

async function loadCostSummary() {
  loading.value = true
  localError.value = null
  try {
    summary.value = await consoleApi.getCostSummary({
      period: period.value || undefined,
      account_id: isSuperAdmin.value && accountId.value.trim() ? accountId.value.trim() : undefined,
      region: isSuperAdmin.value && region.value.trim() ? region.value.trim() : undefined,
    })
    if (summary.value.updated_at) {
      auth.markDataFresh(summary.value.updated_at)
    }
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
    await nextTick()
    await renderChart()
  }
}

async function renderChart() {
  if (!chartEl.value || !summary.value) return
  try {
    if (!chartInstance) {
      const echarts = await loadECharts()
      if (!chartEl.value) return
      chartInstance = echarts.init(chartEl.value)
    }
    const trend = summary.value.daily_trend ?? []
    const dates = trend.map((d) => d.date)
    const vals = trend.map((d) => moneyToDecimalNumber(d.amount) ?? 0)
    const currency = trend[0]?.amount.currency ?? summary.value.currency_summaries[0]?.currency ?? 'USD'
    chartInstance.setOption(
      {
        tooltip: { trigger: 'axis' },
        grid: { left: 52, right: 20, top: 28, bottom: 32 },
        xAxis: { type: 'category', data: dates.length ? dates : ['暂无趋势数据'] },
        yAxis: { type: 'value', name: currency },
        series: [
          {
            name: `每日消费 (${currency})`,
            type: 'bar',
            data: vals.length ? vals : [0],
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

async function handleManualRefresh() {
  if (!isSuperAdmin.value) return
  refreshing.value = true
  localError.value = null
  try {
    const res = await consoleApi.refreshCost()
    notice.value = res.message || `已提交账单手动刷新任务 (${res.job_id ?? res.status})。`
    auth.announceStatus(notice.value, 'polite')
    await loadCostSummary()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    refreshing.value = false
  }
}

onMounted(() => {
  void loadCostSummary()
})

onBeforeUnmount(() => {
  chartInstance?.dispose()
  chartInstance = null
})
</script>

<template>
  <section class="cp-console-page" data-testid="cost-overview-page">
    <header class="cp-console-header">
      <div class="cp-console-title-group">
        <span class="cp-badge cp-badge-primary">
          {{ isSuperAdmin ? '全局账号账单视角' : '个人可分摊费用视角' }}
        </span>
        <h1>成本总览与每日趋势</h1>
        <p class="cp-console-subtitle">
          <template v-if="isSuperAdmin">
            按账号、服务与区域查看本月、上月、Lightsail 消费、预测费用与每日趋势（缺失项绝不填零）。
          </template>
          <template v-else>
            仅展示本人按归属期可用量与可分摊费用及估算说明（缺失项绝不填零）。
          </template>
        </p>
      </div>
      <div class="cp-console-actions">
        <DataFreshnessBadge
          v-if="summary"
          :updated-at="summary.updated_at"
          label="账单更新"
          :timezone="userTimezone"
        />
        <button
          v-if="isSuperAdmin"
          type="button"
          class="cp-btn cp-btn-primary"
          :disabled="refreshing"
          data-testid="cost-refresh-btn"
          @click="handleManualRefresh"
        >
          {{ refreshing ? '刷新触发中…' : '手动刷新账单' }}
        </button>
        <DisabledActionHint
          v-else
          id="cost-refresh-disabled"
          :disabled="true"
          reason="仅超级管理员可触发受频控的 AWS Cost Explorer 手动刷新"
        />
      </div>
    </header>

    <nav class="cp-tabs" aria-label="费用中心导航">
      <router-link class="cp-tab-btn active" to="/cost">成本总览</router-link>
      <router-link class="cp-tab-btn" to="/cost/credits">AWS Credits</router-link>
      <router-link class="cp-tab-btn" to="/cost/budgets">预算与告警</router-link>
    </nav>

    <div
      v-if="summary?.estimated_query_cost_notice"
      class="cp-notice-box cp-notice-primary"
      data-testid="cost-query-notice"
    >
      {{ summary.estimated_query_cost_notice }}
    </div>

    <div class="cp-filter-bar">
      <div class="cp-field-group">
        <label for="cost-period">账单周期</label>
        <select id="cost-period" v-model="period" class="cp-input-inline" data-testid="cost-period-select">
          <option value="current_month">本月 (current_month)</option>
          <option value="last_month">上月 (last_month)</option>
          <option value="last_30d">近 30 天 (last_30d)</option>
          <option value="last_7d">近 7 天 (last_7d)</option>
        </select>
      </div>
      <template v-if="isSuperAdmin">
        <div class="cp-field-group">
          <label for="cost-account">云账号 ID（可选）</label>
          <input
            id="cost-account"
            v-model="accountId"
            type="text"
            class="cp-input-inline"
            placeholder="例如 acc_01..."
            data-testid="cost-account-input"
          />
        </div>
        <div class="cp-field-group">
          <label for="cost-region">区域（可选）</label>
          <input
            id="cost-region"
            v-model="region"
            type="text"
            class="cp-input-inline"
            placeholder="例如 ap-northeast-1"
            data-testid="cost-region-input"
          />
        </div>
      </template>
      <button type="button" class="cp-btn" :disabled="loading" data-testid="cost-apply-filter-btn" @click="loadCostSummary">
        查询费用
      </button>
    </div>

    <ErrorBanner
      :error="localError"
      :allow-retry="true"
      @retry="loadCostSummary"
      @dismiss="localError = null"
    />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite">
      {{ notice }}
    </div>

    <div v-if="loading && !summary" class="cp-card" aria-busy="true">正在加载成本汇总数据…</div>

    <template v-else-if="summary">
      <div class="cp-card">
        <div class="cp-console-header" style="margin-bottom: 10px">
          <div>
            <h2 style="margin: 0; font-size: 16px">币种分列消费汇总 ({{ summary.period }})</h2>
            <p v-if="summary.availability_note" class="cp-console-subtitle">{{ summary.availability_note }}</p>
          </div>
          <span v-if="availabilityMeta" :class="availabilityMeta.badgeClass" data-testid="cost-availability-badge">
            <span aria-hidden="true">{{ availabilityMeta.icon }}</span>
            <span>{{ availabilityMeta.label }}</span>
          </span>
        </div>

        <div
          v-if="summary.availability === 'permission_denied' || summary.availability === 'unavailable' || summary.availability === 'delayed'"
          class="cp-notice-box cp-notice-warning"
          style="margin-bottom: 12px"
          data-testid="cost-availability-warning"
        >
          {{ availabilityMeta?.description }}
          <template v-if="summary.availability_note">（{{ summary.availability_note }}）</template>
        </div>

        <div v-if="summary.currency_summaries.length === 0" class="cp-empty-state" data-testid="cost-summary-empty">
          当前条件暂无可用费用记录（系统绝不以 0 填补未知账单数值）。
        </div>

        <div v-else class="cp-grid-2">
          <article
            v-for="cs in summary.currency_summaries"
            :key="cs.currency"
            class="cp-notice-box"
            :data-testid="`cost-currency-${cs.currency}`"
          >
            <div class="cp-mobile-card-row" style="margin-bottom: 6px">
              <strong style="font-size: 15px">{{ cs.currency }} 费用明细</strong>
              <span class="cp-badge cp-badge-primary">{{ cs.currency }}</span>
            </div>
            <div class="cp-mobile-card-row">
              <span>本月已发生费用</span>
              <strong>{{ formatMoney(cs.current_month_spend, '未提供') }}</strong>
            </div>
            <div class="cp-mobile-card-row">
              <span>上月总费用</span>
              <span>{{ formatMoney(cs.last_month_spend, '未提供') }}</span>
            </div>
            <div class="cp-mobile-card-row">
              <span>Lightsail 消费</span>
              <span>{{ formatMoney(cs.lightsail_spend, '未提供') }}</span>
            </div>
            <div class="cp-mobile-card-row">
              <span>本月预测费用</span>
              <span>{{ formatMoney(cs.forecast_spend, '暂不可用') }}</span>
            </div>
            <div v-if="cs.allocated_spend" class="cp-mobile-card-row">
              <span>本人可分摊费用</span>
              <strong>{{ formatMoney(cs.allocated_spend) }}</strong>
            </div>
            <div v-if="cs.unallocated_spend" class="cp-mobile-card-row">
              <span>未分摊共享/公共项</span>
              <span>{{ formatMoney(cs.unallocated_spend) }}</span>
            </div>
            <p class="cp-field-help" style="margin-top: 6px">{{ cs.scope_note }}</p>
          </article>
        </div>
      </div>

      <div class="cp-card">
        <h2 style="margin: 0 0 10px; font-size: 16px">每日费用趋势</h2>
        <div
          ref="chartEl"
          class="cp-chart-container"
          :data-chart-ready="chartReady"
          aria-label="每日费用趋势柱状图"
        />

        <div v-if="summary.daily_trend.length > 0" class="cp-table-wrap" style="margin-top: 12px">
          <table class="cp-table">
            <thead>
              <tr>
                <th>日期</th>
                <th>费用</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in summary.daily_trend" :key="row.date">
                <td>{{ row.date }}</td>
                <td>{{ formatMoney(row.amount) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-if="summary.daily_trend.length > 0" class="cp-mobile-cards" style="margin-top: 12px">
          <div v-for="row in summary.daily_trend" :key="`m-${row.date}`" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ row.date }}</strong>
              <span>{{ formatMoney(row.amount) }}</span>
            </div>
          </div>
        </div>
      </div>
    </template>
  </section>
</template>
