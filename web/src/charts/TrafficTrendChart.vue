<script lang="ts">
export type { TrafficTrendPoint } from './chartUtils'
</script>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { loadECharts } from './echarts'
import {
  escapeHtml,
  formatAxisBinaryBytes,
  formatBinaryBytes,
  isFiniteNumber,
  observeElementResize,
  observeElementVisibility,
  prefersReducedMotion,
  type TrafficTrendPoint,
} from './chartUtils'

const props = withDefaults(
  defineProps<{
    points: TrafficTrendPoint[]
    loading?: boolean
    error?: string | null
    unitMode?: 'auto' | 'bytes'
    showForecast?: boolean
    thresholdBytes?: number | null
    thresholdLabel?: string
    height?: number
    emptyText?: string
    title?: string
  }>(),
  {
    loading: false,
    error: null,
    unitMode: 'auto',
    showForecast: false,
    thresholdBytes: null,
    thresholdLabel: '配额阈值',
    height: 256,
    emptyText: '当前范围暂无采样',
    title: '流量趋势',
  },
)

const emit = defineEmits<{
  retry: []
  'point-select': [point: TrafficTrendPoint, index: number]
}>()

interface EChartsInstanceLike {
  setOption: (option: Record<string, unknown>, notMerge?: boolean) => void
  resize: () => void
  dispose: () => void
  on?: (eventName: string, handler: (params: { dataIndex?: number }) => void) => void
  dispatchAction?: (payload: Record<string, unknown>) => void
}

const chartEl = ref<HTMLDivElement | null>(null)
const isVisible = ref(false)
const showTable = ref(false)
const showInbound = ref(true)
const showOutbound = ref(true)
const showLegacyTotal = ref(true)
const showForecastSeries = ref(true)
const chartError = ref<string | null>(null)

let chartInstance: EChartsInstanceLike | null = null
let stopVisibilityObserver: (() => void) | null = null
let stopResizeObserver: (() => void) | null = null
let disposed = false

const hasPoints = computed(() => props.points.length > 0)
const hasForecastPoints = computed(
  () => props.showForecast && props.points.some((p) => p.isForecast),
)
const hasLegacyPoints = computed(() =>
  props.points.some(
    (p) => p.isLegacyTotalOnly && p.bytesIn === null && p.bytesOut === null && isFiniteNumber(p.totalBytes),
  ),
)

const inboundValidCount = computed(
  () => props.points.filter((p) => !p.isForecast && isFiniteNumber(p.bytesIn)).length,
)
const outboundValidCount = computed(
  () => props.points.filter((p) => !p.isForecast && isFiniteNumber(p.bytesOut)).length,
)
const legacyValidCount = computed(
  () =>
    props.points.filter(
      (p) => p.isLegacyTotalOnly && isFiniteNumber(p.totalBytes),
    ).length,
)

function buildOption(): Record<string, unknown> {
  const reducedMotion = prefersReducedMotion()
  const labels = props.points.map((p) => p.label)

  const inboundData = props.points.map((p) =>
    !p.isForecast && isFiniteNumber(p.bytesIn) ? p.bytesIn : null,
  )
  const outboundData = props.points.map((p) =>
    !p.isForecast && isFiniteNumber(p.bytesOut) ? p.bytesOut : null,
  )
  const legacyData = props.points.map((p) =>
    p.isLegacyTotalOnly && p.bytesIn === null && p.bytesOut === null && isFiniteNumber(p.totalBytes)
      ? p.totalBytes
      : null,
  )

  const series: Record<string, unknown>[] = []

  const markLineData: Record<string, unknown>[] = []
  if (isFiniteNumber(props.thresholdBytes) && props.thresholdBytes > 0) {
    markLineData.push({
      yAxis: props.thresholdBytes,
      name: props.thresholdLabel || '配额阈值',
      lineStyle: {
        color: '#FF9900',
        type: 'dashed',
        width: 1.5,
      },
      label: {
        formatter: () =>
          `${props.thresholdLabel || '配额阈值'}: ${formatBinaryBytes(props.thresholdBytes, props.unitMode)}`,
        color: '#8B4B00',
        backgroundColor: '#FFF5DE',
        padding: [2, 6],
        borderRadius: 4,
      },
    })
  }
  const thresholdMarkLine = markLineData.length > 0 ? { symbol: 'none', data: markLineData } : undefined

  if (showInbound.value) {
    series.push({
      name: '入站',
      type: 'line',
      smooth: 0.35,
      connectNulls: false,
      showSymbol: inboundValidCount.value === 1,
      symbol: 'circle',
      symbolSize: 10,
      lineStyle: {
        color: '#00BF82',
        width: 3,
      },
      itemStyle: {
        color: '#00BF82',
        borderColor: '#FFFFFF',
        borderWidth: 2,
      },
      emphasis: {
        focus: 'series',
        scale: true,
        itemStyle: {
          color: '#00BF82',
          borderColor: '#FFFFFF',
          borderWidth: 2,
        },
      },
      areaStyle: {
        color: {
          type: 'linear',
          x: 0,
          y: 0,
          x2: 0,
          y2: 1,
          colorStops: [
            { offset: 0, color: 'rgba(0, 191, 130, 0.18)' },
            { offset: 1, color: 'rgba(0, 191, 130, 0.02)' },
          ],
        },
      },
      data: inboundData,
    })
  }

  if (showOutbound.value) {
    series.push({
      name: '出站',
      type: 'line',
      smooth: 0.35,
      connectNulls: false,
      showSymbol: outboundValidCount.value === 1,
      symbol: 'circle',
      symbolSize: 10,
      lineStyle: {
        color: '#8585FF',
        width: 3,
      },
      itemStyle: {
        color: '#8585FF',
        borderColor: '#FFFFFF',
        borderWidth: 2,
      },
      emphasis: {
        focus: 'series',
        scale: true,
        itemStyle: {
          color: '#8585FF',
          borderColor: '#FFFFFF',
          borderWidth: 2,
        },
      },
      areaStyle: {
        color: {
          type: 'linear',
          x: 0,
          y: 0,
          x2: 0,
          y2: 1,
          colorStops: [
            { offset: 0, color: 'rgba(133, 133, 255, 0.18)' },
            { offset: 1, color: 'rgba(133, 133, 255, 0.02)' },
          ],
        },
      },
      data: outboundData,
    })
  }

  if (hasLegacyPoints.value && showLegacyTotal.value) {
    series.push({
      name: '合计（旧口径）',
      type: 'line',
      smooth: 0.25,
      connectNulls: false,
      showSymbol: legacyValidCount.value === 1,
      symbol: 'circle',
      symbolSize: 8,
      lineStyle: {
        color: '#526176',
        width: 2,
        type: 'dashed',
      },
      itemStyle: {
        color: '#526176',
        borderColor: '#FFFFFF',
        borderWidth: 2,
      },
      data: legacyData,
    })
  }

  if (hasForecastPoints.value && showForecastSeries.value) {
    const forecastData: Array<number | null> = props.points.map((p, idx) => {
      if (p.isForecast) {
        if (isFiniteNumber(p.totalBytes)) return p.totalBytes
        if (isFiniteNumber(p.bytesIn) && isFiniteNumber(p.bytesOut)) {
          return p.bytesIn + p.bytesOut
        }
        return isFiniteNumber(p.bytesIn) ? p.bytesIn : isFiniteNumber(p.bytesOut) ? p.bytesOut : null
      }
      const next = props.points[idx + 1]
      if (next?.isForecast) {
        if (isFiniteNumber(p.totalBytes)) return p.totalBytes
        if (isFiniteNumber(p.bytesIn) && isFiniteNumber(p.bytesOut)) {
          return p.bytesIn + p.bytesOut
        }
        return isFiniteNumber(p.bytesIn) ? p.bytesIn : null
      }
      return null
    })

    series.push({
      name: '趋势预测',
      type: 'line',
      smooth: 0.35,
      connectNulls: false,
      showSymbol: false,
      symbol: 'circle',
      symbolSize: 8,
      lineStyle: {
        color: '#FF9900',
        width: 2,
        type: 'dashed',
      },
      itemStyle: {
        color: '#FF9900',
        borderColor: '#FFFFFF',
        borderWidth: 2,
      },
      data: forecastData,
    })
  }

  if (thresholdMarkLine) {
    if (series.length > 0) {
      series[0]!.markLine = thresholdMarkLine
    } else {
      series.push({
        name: props.thresholdLabel || '配额阈值',
        type: 'line',
        silent: true,
        tooltip: { show: false },
        showSymbol: false,
        lineStyle: { width: 0 },
        data: labels.map(() => null),
        markLine: thresholdMarkLine,
      })
    }
  }

  return {
    animation: !reducedMotion,
    animationDuration: reducedMotion ? 0 : 260,
    animationEasing: 'cubicOut',
    grid: {
      left: 62,
      right: 16,
      top: 18,
      bottom: 28,
      containLabel: false,
    },
    tooltip: {
      trigger: 'axis',
      backgroundColor: '#111827',
      borderColor: '#111827',
      borderWidth: 0,
      borderRadius: 8,
      padding: [8, 12],
      textStyle: {
        color: '#FFFFFF',
        fontSize: 13,
      },
      axisPointer: {
        type: 'line',
        lineStyle: {
          color: '#C9D5E2',
          type: 'dashed',
          width: 1,
        },
      },
      formatter: (rawParams: unknown) => {
        const list = Array.isArray(rawParams) ? rawParams : [rawParams]
        const first = list[0] as { dataIndex?: number; axisValueLabel?: string } | undefined
        const idx = typeof first?.dataIndex === 'number' ? first.dataIndex : -1
        const point = idx >= 0 ? props.points[idx] : undefined
        const header = point?.timestamp || point?.label || first?.axisValueLabel || ''
        const lines: string[] = [`<div style="font-weight:600;margin-bottom:4px">${escapeHtml(header)}</div>`]
        for (const item of list as Array<{ seriesName?: string; value?: unknown; color?: string }>) {
          const val = typeof item.value === 'number' ? formatBinaryBytes(item.value, props.unitMode) : '暂无采样'
          const dotColor = typeof item.color === 'string' ? item.color : '#00BF82'
          lines.push(
            `<div style="display:flex;align-items:center;justify-content:space-between;gap:14px;font-variant-numeric:tabular-nums">` +
              `<span style="display:inline-flex;align-items:center;gap:6px">` +
              `<span style="display:inline-block;width:8px;height:8px;border-radius:999px;background:${dotColor};border:1.5px solid #fff"></span>` +
              `${escapeHtml(item.seriesName || '')}</span>` +
              `<strong>${escapeHtml(val)}</strong>` +
              `</div>`,
          )
        }
        if (point?.qualityLabel) {
          lines.push(
            `<div style="margin-top:4px;font-size:12px;color:#CBD5E1">状态：${escapeHtml(point.qualityLabel)}</div>`,
          )
        }
        return lines.join('')
      },
    },
    xAxis: {
      type: 'category',
      boundaryGap: false,
      data: labels,
      axisLine: { lineStyle: { color: '#E3EAF0' } },
      axisTick: { show: false },
      axisLabel: {
        color: '#526176',
        fontSize: 12,
        margin: 10,
      },
    },
    yAxis: {
      type: 'value',
      splitNumber: 5,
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
        formatter: (val: number) => formatAxisBinaryBytes(val, props.unitMode),
      },
    },
    series,
  }
}

async function renderChart() {
  if (disposed || !isVisible.value || !chartEl.value || !hasPoints.value || props.loading || props.error) {
    return
  }
  try {
    chartError.value = null
    if (!chartInstance) {
      const echarts = await loadECharts()
      if (disposed || !chartEl.value) return
      if (!chartInstance) {
        chartInstance = echarts.init(chartEl.value) as unknown as EChartsInstanceLike
        chartInstance.on?.('click', (params) => {
          if (typeof params.dataIndex === 'number') {
            const pt = props.points[params.dataIndex]
            if (pt) {
              emit('point-select', pt, params.dataIndex)
            }
          }
        })
      }
    }
    chartInstance.setOption(buildOption(), true)
  } catch {
    chartError.value = '图表渲染失败，请重试或展开下方数据表查看'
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

function toggleSeries(seriesKey: 'in' | 'out' | 'legacy' | 'forecast') {
  if (seriesKey === 'in') showInbound.value = !showInbound.value
  else if (seriesKey === 'out') showOutbound.value = !showOutbound.value
  else if (seriesKey === 'legacy') showLegacyTotal.value = !showLegacyTotal.value
  else showForecastSeries.value = !showForecastSeries.value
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
  () => [
    props.points,
    props.loading,
    props.error,
    props.unitMode,
    props.showForecast,
    props.thresholdBytes,
    props.thresholdLabel,
    showInbound.value,
    showOutbound.value,
    showLegacyTotal.value,
    showForecastSeries.value,
  ],
  async () => {
    if (!hasPoints.value || props.loading || props.error) {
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
  <div class="cp-traffic-chart" :aria-busy="loading ? 'true' : 'false'">
    <div class="cp-traffic-chart-toolbar">
      <div class="cp-traffic-legend" role="group" aria-label="流量系列图例">
        <button
          type="button"
          class="cp-legend-btn"
          :class="{ 'is-off': !showInbound }"
          :aria-pressed="showInbound"
          @click="toggleSeries('in')"
        >
          <span class="cp-legend-dot" style="background: #00bf82" aria-hidden="true" />
          <span>入站</span>
        </button>
        <button
          type="button"
          class="cp-legend-btn"
          :class="{ 'is-off': !showOutbound }"
          :aria-pressed="showOutbound"
          @click="toggleSeries('out')"
        >
          <span class="cp-legend-dot" style="background: #8585ff" aria-hidden="true" />
          <span>出站</span>
        </button>
        <button
          v-if="hasLegacyPoints"
          type="button"
          class="cp-legend-btn"
          :class="{ 'is-off': !showLegacyTotal }"
          :aria-pressed="showLegacyTotal"
          @click="toggleSeries('legacy')"
        >
          <span class="cp-legend-dot" style="background: #526176" aria-hidden="true" />
          <span>合计</span>
        </button>
        <button
          v-if="hasForecastPoints"
          type="button"
          class="cp-legend-btn"
          :class="{ 'is-off': !showForecastSeries }"
          :aria-pressed="showForecastSeries"
          @click="toggleSeries('forecast')"
        >
          <span class="cp-legend-dot" style="background: #ff9900" aria-hidden="true" />
          <span>预测</span>
        </button>
      </div>

      <button
        v-if="hasPoints && !loading"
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
      aria-label="正在加载流量趋势图"
    />

    <div
      v-else-if="error || chartError"
      class="cp-chart-state-box cp-chart-state-error"
      :style="{ minHeight: `${height}px` }"
      role="alert"
    >
      <p class="cp-chart-state-msg">{{ error || chartError }}</p>
      <button type="button" class="cp-btn cp-btn-sm" @click="handleRetry">重试</button>
    </div>

    <div
      v-else-if="!hasPoints"
      class="cp-chart-state-box"
      :style="{ minHeight: `${height}px` }"
      data-testid="traffic-chart-empty"
    >
      <p class="cp-chart-state-msg">{{ emptyText }}</p>
    </div>

    <div
      v-else
      ref="chartEl"
      class="cp-traffic-chart-canvas"
      :style="{ height: `${height}px` }"
      role="img"
      :aria-label="title"
    />

    <div v-if="showTable && hasPoints && !loading" class="cp-chart-table-wrap">
      <table class="cp-chart-data-table">
        <caption class="sr-only">{{ title }}明细数据表</caption>
        <thead>
          <tr>
            <th scope="col">时间点</th>
            <th scope="col" class="is-num">入站</th>
            <th scope="col" class="is-num">出站</th>
            <th v-if="hasLegacyPoints || points.some((p) => p.totalBytes != null)" scope="col" class="is-num">
              合计
            </th>
            <th scope="col">状态</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(pt, idx) in points" :key="`${pt.label}-${idx}`">
            <td>{{ pt.timestamp || pt.label }}</td>
            <td class="is-num cp-num">{{ formatBinaryBytes(pt.bytesIn, unitMode) }}</td>
            <td class="is-num cp-num">{{ formatBinaryBytes(pt.bytesOut, unitMode) }}</td>
            <td v-if="hasLegacyPoints || points.some((p) => p.totalBytes != null)" class="is-num cp-num">
              {{
                isFiniteNumber(pt.totalBytes)
                  ? formatBinaryBytes(pt.totalBytes, unitMode)
                  : isFiniteNumber(pt.bytesIn) && isFiniteNumber(pt.bytesOut)
                    ? formatBinaryBytes(pt.bytesIn + pt.bytesOut, unitMode)
                    : '—'
              }}
            </td>
            <td>
              {{ pt.isForecast ? '预测' : pt.isLegacyTotalOnly ? '旧口径合计' : pt.qualityLabel || '正常' }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<style scoped>
.cp-traffic-chart {
  display: flex;
  flex-direction: column;
  gap: 10px;
  width: 100%;
}

.cp-traffic-chart-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.cp-traffic-legend {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
}

.cp-legend-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 8px;
  border: 1px solid transparent;
  border-radius: 8px;
  background: transparent;
  color: var(--cp-text, #080b0d);
  font-size: 14px;
  font-weight: 500;
  cursor: pointer;
  transition: opacity 120ms ease, background-color 120ms ease;
}

.cp-legend-btn:hover {
  background: var(--cp-surface-muted, #f4f6f9);
}

.cp-legend-btn.is-off {
  opacity: 0.45;
  text-decoration: line-through;
}

.cp-legend-dot {
  width: 10px;
  height: 10px;
  border-radius: 999px;
  flex-shrink: 0;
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

.cp-traffic-chart-canvas {
  width: 100%;
  min-height: 180px;
}

.cp-chart-state-box {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 10px;
  border: 1px dashed var(--cp-border, #d5dfe9);
  border-radius: 12px;
  background: var(--cp-surface-muted, #f4f6f9);
  padding: 20px;
  text-align: center;
}

.cp-chart-state-error {
  border-color: var(--cp-danger-border, #b4232e);
  background: var(--cp-danger-bg, #fff0f1);
}

.cp-chart-state-msg {
  margin: 0;
  font-size: 14px;
  color: var(--cp-text-muted, #526176);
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
  .cp-legend-btn,
  .cp-table-toggle-btn {
    min-height: 40px;
    min-width: 40px;
  }
}

@media (max-width: 767px) {
  .cp-traffic-chart-canvas,
  .cp-skeleton-chart,
  .cp-chart-state-box {
    order: 1;
  }

  .cp-traffic-chart-canvas {
    height: 220px !important;
  }

  .cp-traffic-chart-toolbar {
    order: 2;
  }

  .cp-chart-table-wrap {
    order: 3;
  }

  .cp-legend-btn,
  .cp-table-toggle-btn {
    min-height: 44px;
    min-width: 44px;
  }
}
</style>
