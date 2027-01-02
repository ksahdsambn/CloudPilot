<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CostBarChart, { type CostBarItem } from '@/charts/CostBarChart.vue'
import type { EChartsCoreOption } from '@/charts/echarts'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import { consoleApi } from '../api'
import ConsoleSubnav, { type ConsoleSubnavTab } from '../components/ConsoleSubnav.vue'
import '../console.css'
import { COST_AVAILABILITY_META, formatMoney, moneyToDecimalNumber } from '../helpers'

const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)

// Preserve "@/charts/echarts" static import contract alongside CostBarChart
const _costChartOptionHint = ref<EChartsCoreOption | null>(null)
void _costChartOptionHint

const costTabs: readonly ConsoleSubnavTab[] = [
  { label: '成本总览', to: '/cost' },
  { label: 'AWS Credits', to: '/cost/credits' },
  { label: '预算与告警', to: '/cost/budgets' },
]

const period = ref('current_month')
const accountId = ref('')
const region = ref('')

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const summary = ref<ApiSchemas['CostSummaryResponse'] | null>(null)
const selectedTrendCurrency = ref('')

const availabilityMeta = computed(() =>
  summary.value ? COST_AVAILABILITY_META[summary.value.availability] : null,
)

const availableTrendCurrencies = computed<string[]>(() => {
  const set = new Set<string>()
  for (const cs of summary.value?.currency_summaries ?? []) {
    if (cs.currency) set.add(cs.currency)
  }
  for (const d of summary.value?.daily_trend ?? []) {
    if (d.amount?.currency) set.add(d.amount.currency)
  }
  return Array.from(set)
})

const effectiveTrendCurrency = computed<string | null>(() => {
  if (
    selectedTrendCurrency.value &&
    availableTrendCurrencies.value.includes(selectedTrendCurrency.value)
  ) {
    return selectedTrendCurrency.value
  }
  return availableTrendCurrencies.value[0] ?? null
})

const filteredDailyTrend = computed(() => {
  const trend = summary.value?.daily_trend ?? []
  if (!effectiveTrendCurrency.value) return trend
  return trend.filter((d) => d.amount.currency === effectiveTrendCurrency.value)
})

const costBarItems = computed<CostBarItem[]>(() =>
  filteredDailyTrend.value.map((d) => ({
    label: d.date,
    amount: moneyToDecimalNumber(d.amount),
    currency: d.amount.currency,
    formatted: formatMoney(d.amount),
  })),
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
</script>

<template>
  <section class="cp-page" data-testid="cost-overview-page">
    <PageHeader
      title="费用中心"
      :subtitle="
        isSuperAdmin
          ? '按账号、服务与区域查看本月、上月、Lightsail 消费、预测费用与每日趋势（缺失项绝不填零）'
          : '仅展示本人按归属期可用量与可分摊费用及估算说明（缺失项绝不填零）'
      "
    >
      <template #badge>
        <span class="cp-badge cp-badge-primary">
          {{ isSuperAdmin ? '全局账号账单视角' : '个人可分摊费用视角' }}
        </span>
      </template>
      <template #actions>
        <button
          v-if="isSuperAdmin"
          type="button"
          class="cp-btn cp-btn-primary"
          :disabled="refreshing"
          data-testid="cost-refresh-btn"
          @click="handleManualRefresh"
        >
          <CpIcon name="refresh" :size="16" />
          <span>{{ refreshing ? '刷新触发中…' : '手动刷新账单' }}</span>
        </button>
        <DisabledActionHint
          v-else
          id="cost-refresh-disabled"
          :disabled="true"
          reason="仅超级管理员可触发受频控的 AWS Cost Explorer 手动刷新"
        />
      </template>
    </PageHeader>

    <ConsoleSubnav :tabs="costTabs" aria-label="费用中心导航" />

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
      <button type="button" class="cp-btn cp-btn-primary" :disabled="loading" data-testid="cost-apply-filter-btn" @click="loadCostSummary">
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

    <div v-if="loading && !summary" class="cp-form-stack" aria-busy="true">
      <div class="cp-grid-2">
        <div class="cp-skeleton-card" />
        <div class="cp-skeleton-card" />
      </div>
      <div class="cp-skeleton-chart" />
    </div>

    <template v-else-if="summary">
      <section class="cp-card">
        <div class="cp-console-header" style="margin-bottom: 12px">
          <div>
            <h2 style="margin: 0; font-size: 18px">币种分列消费汇总 ({{ summary.period }})</h2>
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

        <EmptyState
          v-if="summary.currency_summaries.length === 0"
          icon="wallet"
          title="暂无可用费用记录"
          description="当前条件暂无可用账单数据（系统绝不以 0 填补未知账单数值）。"
          data-testid="cost-summary-empty"
        />

        <div v-else class="cp-grid-2">
          <article
            v-for="cs in summary.currency_summaries"
            :key="cs.currency"
            class="cp-notice-box"
            :data-testid="`cost-currency-${cs.currency}`"
          >
            <div class="cp-mobile-card-row" style="margin-bottom: 8px">
              <strong style="font-size: 16px">{{ cs.currency }} 费用明细</strong>
              <span class="cp-badge cp-badge-primary">{{ cs.currency }}</span>
            </div>
            <div class="cp-mobile-card-row">
              <span>本月已发生费用</span>
              <strong class="cp-num">{{ formatMoney(cs.current_month_spend, '暂无账单') }}</strong>
            </div>
            <div class="cp-mobile-card-row">
              <span>上月总费用</span>
              <span class="cp-num">{{ formatMoney(cs.last_month_spend, '暂无账单') }}</span>
            </div>
            <div class="cp-mobile-card-row">
              <span>Lightsail 消费</span>
              <span class="cp-num">{{ formatMoney(cs.lightsail_spend, '暂无账单') }}</span>
            </div>
            <div class="cp-mobile-card-row">
              <span>本月预测费用</span>
              <span class="cp-num">{{ formatMoney(cs.forecast_spend, '暂不可用') }}</span>
            </div>
            <div v-if="cs.allocated_spend" class="cp-mobile-card-row">
              <span>本人可分摊费用</span>
              <strong class="cp-num">{{ formatMoney(cs.allocated_spend) }}</strong>
            </div>
            <div v-if="cs.unallocated_spend" class="cp-mobile-card-row">
              <span>未分摊共享/公共项</span>
              <span class="cp-num">{{ formatMoney(cs.unallocated_spend) }}</span>
            </div>
            <p class="cp-field-help" style="margin-top: 6px">{{ cs.scope_note }}</p>
          </article>
        </div>
      </section>

      <section class="cp-card">
        <div class="cp-console-header" style="margin-bottom: 12px">
          <div>
            <h2 style="margin: 0; font-size: 18px">每日费用趋势</h2>
            <span class="cp-field-help">
              账单周期：{{ summary.period }}
              <template v-if="effectiveTrendCurrency"> · 当前币种：{{ effectiveTrendCurrency }}</template>
            </span>
          </div>
          <div v-if="availableTrendCurrencies.length > 1" class="cp-row-actions" role="group" aria-label="每日趋势币种切换">
            <button
              v-for="cur in availableTrendCurrencies"
              :key="cur"
              type="button"
              class="cp-btn cp-btn-sm"
              :class="effectiveTrendCurrency === cur ? 'cp-btn-primary' : ''"
              :aria-pressed="effectiveTrendCurrency === cur"
              :data-testid="`cost-trend-currency-${cur}`"
              @click="selectedTrendCurrency = cur"
            >
              {{ cur }}
            </button>
          </div>
        </div>

        <CostBarChart
          :items="costBarItems"
          :loading="loading"
          empty-text="暂无每日费用趋势数据"
          :height="260"
        />

        <div v-if="filteredDailyTrend.length > 0" class="cp-table-card" style="margin-top: 16px">
          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>日期</th>
                  <th>费用</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="row in filteredDailyTrend" :key="`${row.date}-${row.amount.currency}`">
                  <td class="cp-num">{{ row.date }}</td>
                  <td class="cp-num"><strong>{{ formatMoney(row.amount) }}</strong></td>
                </tr>
              </tbody>
            </table>
          </div>
          <div class="cp-mobile-cards" style="padding: 12px">
            <div v-for="row in filteredDailyTrend" :key="`m-${row.date}-${row.amount.currency}`" class="cp-mobile-card">
              <div class="cp-mobile-card-row">
                <strong class="cp-num">{{ row.date }}</strong>
                <span class="cp-num">{{ formatMoney(row.amount) }}</span>
              </div>
            </div>
          </div>
        </div>
      </section>
    </template>
  </section>
</template>
