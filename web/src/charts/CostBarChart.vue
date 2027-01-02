<script lang="ts">
export type { CostBarItem } from './chartUtils'
</script>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { loadECharts } from './echarts'
import {
  escapeHtml,
  isFiniteNumber,
  observeElementResize,
  observeElementVisibility,
  prefersReducedMotion,
  type CostBarItem,
} from './chartUtils'

const props = withDefaults(
  defineProps<{
    items: CostBarItem[]
    loading?: boolean
    emptyText?: string
    height?: number
  }>(),
  {
    loading: false,
    emptyText: '暂无每日费用数据',
    height: 240,
  },
)

const emit = defineEmits<{
  retry: []
}>()

interface EChartsInstanceLike {
  setOption: (option: Record<string, unknown>, notMerge?: boolean) => void
  resize: () => void
  dispose: () => void
  dispatchAction?: (payload: Record<string, unknown>) => void
}

const chartEl = ref<HTMLDivElement | null>(null)
const isVisible = ref(false)
const showTable = ref(false)
const chartError = ref<string | null>(null)

let chartInstance: EChartsInstanceLike | null = null
let stopVisibilityObserver: (() => void) | null = null
let stopResizeObserver: (() => void) | null = null
let disposed = false

const hasItems = computed(() => props.items.length > 0)
const primaryCurrency = computed(() => props.items[0]?.currency || 'USD')

function formatAmount(amount: number, currency: string): string {
  const abs = Math.abs(amount)
  const decimals = abs > 0 && abs < 0.01 ? 4 : 2
  const sign = amount < 0 ? '-' : ''
  return `${sign}${currency} ${abs.toFixed(decimals)}`
}

function buildOption(): Record<string, unknown> {
  const reducedMotion = prefersReducedMotion()
  const labels = props.items.map((item) => item.label)
  const data = props.items.map((item) => {
    if (!isFiniteNumber(item.amount)) return null
    const isNeg = item.amount < 0
    return {
      value: item.amount,
      itemStyle: {
        color: isNeg ? '#00BF82' : '#909AFF',
        borderRadius: isNeg ? [0, 0, 4, 4] : [4, 4, 0, 0],
      },
    }
  })

  return {
    animation: !reducedMotion,
    animationDuration: reducedMotion ? 0 : 260,
    grid: {
      left: 56,
      right: 16,
      top: 18,
      bottom: 28,
      containLabel: false,
    },
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      backgroundColor: '#111827',
      borderColor: '#111827',
      borderWidth: 0,
      borderRadius: 8,
      padding: [8, 12],
      textStyle: { color: '#FFFFFF', fontSize: 13 },
      formatter: (rawParams: unknown) => {
        const list = Array.isArray(rawParams) ? rawParams : [rawParams]
        const first = list[0] as { dataIndex?: number } | undefined
        const idx = typeof first?.dataIndex === 'number' ? first.dataIndex : -1
        const item = idx >= 0 ? props.items[idx] : undefined
        if (!item) return ''
        const valueStr =
          item.formatted ||
          (isFiniteNumber(item.amount) ? formatAmount(item.amount, item.currency) : '暂无账单')
        return (
          `<div style="font-weight:600;margin-bottom:2px">${escapeHtml(item.label)}</div>` +
          `<div style="font-variant-numeric:tabular-nums">${escapeHtml(valueStr)}</div>`
        )
      },
    },
    xAxis: {
      type: 'category',
      data: labels,
      axisLine: {
        onZero: true,
        lineStyle: { color: '#C9D5E2', width: 1.5 },
      },
      axisTick: { show: false },
      axisLabel: {
        color: '#526176',
        fontSize: 12,
        margin: 10,
      },
    },
    yAxis: {
      type: 'value',
      splitNumber: 4,
      axisLine: { show: false },
      axisTick: { show: false },
      splitLine: {
        lineStyle: {
          color: '#C9D5E2',
          type: 'dashed',
        },
      },
      axisLabel: {
        color: '#526176',
        fontSize: 12,
        formatter: (val: number) => `${primaryCurrency.value} ${val.toFixed(val !== 0 && Math.abs(val) < 1 ? 2 : 0)}`,
      },
    },
    series: [
      {
        name: '费用',
        type: 'bar',
        barMaxWidth: 28,
        data,
      },
    ],
  }
}

async function renderChart() {
  if (disposed || !isVisible.value || !chartEl.value || !hasItems.value || props.loading) {
    return
  }
  try {
    chartError.value = null
    if (!chartInstance) {
      const echarts = await loadECharts()
      if (disposed || !chartEl.value) return
      if (!chartInstance) {
        chartInstance = echarts.init(chartEl.value) as unknown as EChartsInstanceLike
      }
    }
    chartInstance.setOption(buildOption(), true)
  } catch {
    chartError.value = '费用柱状图加载失败，请重试或展开下方数据表查看'
  }
}

function handleRetry() {
  chartError.value = null
  emit('retry')
  void nextTick(() => {
    if (!stopVisibilityObserver && chartEl.value) {
      setupObservers()
    }
    void renderChart()
  })
}

function handleWindowKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape' && chartInstance) {
    chartInstance.dispatchAction?.({ type: 'hideTip' })
  }
}

function cleanupObservers() {
  stopVisibilityObserver?.()
  stopResizeObserver?.()
  stopVisibilityObserver = null
  stopResizeObserver = null
}

function disposeChart() {
  cleanupObservers()
  isVisible.value = false
  if (chartInstance) {
    try {
      chartInstance.dispose()
    } catch {
      // Ignore dispose errors in headless/unmounted canvas environments
    }
    chartInstance = null
  }
}

function setupObservers() {
  cleanupObservers()
  if (!chartEl.value) return

  stopVisibilityObserver = observeElementVisibility(chartEl.value, () => {
    isVisible.value = true
    void nextTick(() => renderChart())
  })
  stopResizeObserver = observeElementResize(chartEl.value, () => {
    chartInstance?.resize()
  })
}

watch(
  chartEl,
  (el) => {
    if (el) {
      setupObservers()
    } else {
      disposeChart()
    }
  },
  { flush: 'post' },
)

watch(
  () => [props.items, props.loading],
  async () => {
    if (!hasItems.value || props.loading) {
      disposeChart()
      return
    }
    await nextTick()
    if (!stopVisibilityObserver && chartEl.value) {
      setupObservers()
    }
    await renderChart()
  },
  { deep: true },
)

onMounted(() => {
  if (typeof window !== 'undefined') {
    window.addEventListener('keydown', handleWindowKeydown)
  }
  if (chartEl.value && !stopVisibilityObserver) {
    setupObservers()
  }
})

onBeforeUnmount(() => {
  disposed = true
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', handleWindowKeydown)
  }
  disposeChart()
})
</script>

<template>
  <div class="cp-cost-chart" :aria-busy="loading ? 'true' : 'false'">
    <div v-if="hasItems && !loading" class="cp-cost-chart-toolbar">
      <span class="cp-cost-currency-hint">币种：{{ primaryCurrency }}</span>
      <button
        type="button"
        class="cp-table-toggle-btn"
        :aria-expanded="showTable"
        @click="showTable = !showTable"
      >
        {{ showTable ? '隐藏数据表' : '查看数据表' }}
      </button>
    </div>

    <div
      v-if="loading"
      class="cp-skeleton-chart"
      :style="{ height: `${height}px` }"
      role="status"
      aria-label="正在加载费用柱状图"
    />

    <div
      v-else-if="chartError"
      class="cp-chart-error"
      :style="{ minHeight: `${height}px` }"
      role="alert"
      data-testid="cost-chart-error"
    >
      <p class="cp-chart-error-msg">{{ chartError }}</p>
      <button type="button" class="cp-btn cp-btn-sm" @click="handleRetry">重试</button>
    </div>

    <div
      v-else-if="!hasItems"
      class="cp-chart-empty"
      :style="{ minHeight: `${height}px` }"
      data-testid="cost-chart-empty"
    >
      {{ emptyText }}
    </div>

    <div
      v-else
      ref="chartEl"
      class="cp-cost-chart-canvas"
      :style="{ height: `${height}px` }"
      role="img"
      aria-label="每日费用柱状图"
    />

    <div v-if="showTable && hasItems && !loading" class="cp-chart-table-wrap">
      <table class="cp-chart-data-table">
        <caption class="sr-only">每日费用明细数据表</caption>
        <thead>
          <tr>
            <th scope="col">日期 / 周期</th>
            <th scope="col" class="is-num">金额</th>
            <th scope="col">币种</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(item, idx) in items" :key="`${item.label}-${idx}`">
            <td>{{ item.label }}</td>
            <td class="is-num cp-num">
              {{
                item.formatted ||
                (isFiniteNumber(item.amount) ? formatAmount(item.amount, item.currency) : '—')
              }}
            </td>
            <td>{{ item.currency }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<style scoped>
.cp-cost-chart {
  display: flex;
  flex-direction: column;
  gap: 10px;
  width: 100%;
}

.cp-cost-chart-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.cp-cost-currency-hint {
  font-size: 13px;
  color: var(--cp-text-muted, #526176);
}

.cp-table-toggle-btn {
  border: 1px solid var(--cp-border, #e3eaf0);
  background: var(--cp-surface, #ffffff);
  color: var(--cp-primary, #005747);
  border-radius: 8px;
  padding: 4px 10px;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
}

.cp-table-toggle-btn:hover {
  background: var(--cp-surface-muted, #f4f6f9);
}

.cp-cost-chart-canvas {
  width: 100%;
  min-height: 180px;
}

.cp-chart-empty {
  display: flex;
  align-items: center;
  justify-content: center;
  border: 1px dashed var(--cp-border, #d5dfe9);
  border-radius: 12px;
  background: var(--cp-surface-muted, #f4f6f9);
  color: var(--cp-text-muted, #526176);
  font-size: 14px;
}

.cp-chart-error {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 10px;
  padding: 20px;
  border: 1px dashed var(--cp-danger-border, #b4232e);
  border-radius: 12px;
  background: var(--cp-danger-bg, #fff0f1);
  text-align: center;
}

.cp-chart-error-msg {
  margin: 0;
  font-size: 14px;
  color: var(--cp-danger, #b4232e);
}

.cp-chart-table-wrap {
  width: 100%;
  overflow-x: auto;
  border: 1px solid var(--cp-border, #e3eaf0);
  border-radius: 12px;
}

.cp-chart-data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

.cp-chart-data-table th,
.cp-chart-data-table td {
  padding: 8px 12px;
  border-bottom: 1px solid var(--cp-border, #e3eaf0);
  text-align: left;
  white-space: nowrap;
}

.cp-chart-data-table th {
  background: var(--cp-surface-muted, #f4f6f9);
  color: var(--cp-text-muted, #526176);
  font-weight: 600;
}

.cp-chart-data-table .is-num {
  text-align: right;
  font-variant-numeric: tabular-nums;
}

.cp-skeleton-chart {
  width: 100%;
  border-radius: 12px;
  background: linear-gradient(90deg, #f4f6f9 25%, #e3eaf0 50%, #f4f6f9 75%);
  background-size: 200% 100%;
}

@media (max-width: 1023px) {
  .cp-table-toggle-btn {
    min-height: 40px;
    min-width: 40px;
  }
}

@media (max-width: 767px) {
  .cp-cost-chart-canvas,
  .cp-skeleton-chart,
  .cp-chart-empty,
  .cp-chart-error {
    order: 1;
  }

  .cp-cost-chart-canvas {
    height: 220px !important;
  }

  .cp-cost-chart-toolbar {
    order: 2;
  }

  .cp-chart-table-wrap {
    order: 3;
  }

  .cp-table-toggle-btn {
    min-height: 44px;
    min-width: 44px;
  }
}
</style>
