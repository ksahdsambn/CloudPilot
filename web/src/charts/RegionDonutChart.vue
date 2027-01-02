<script lang="ts">
export type { RegionDonutItem } from './chartUtils'
</script>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { loadECharts } from './echarts'
import {
  escapeHtml,
  getRegionColor,
  observeElementResize,
  observeElementVisibility,
  prefersReducedMotion,
  type RegionDonutItem,
} from './chartUtils'

const props = withDefaults(
  defineProps<{
    items: RegionDonutItem[]
    totalLabel?: string
    loading?: boolean
    emptyText?: string
    activeRegion?: string | null
  }>(),
  {
    totalLabel: '实例',
    loading: false,
    emptyText: '暂无地区分布数据',
    activeRegion: null,
  },
)

const emit = defineEmits<{
  'select-region': [region: string | null]
  retry: []
}>()

interface EChartsInstanceLike {
  setOption: (option: Record<string, unknown>, notMerge?: boolean) => void
  resize: () => void
  dispose: () => void
  on?: (
    eventName: string,
    handler: (params: { data?: { region?: string; count?: number; name?: string } }) => void,
  ) => void
  dispatchAction?: (payload: Record<string, unknown>) => void
}

const OTHER_REGION_KEY = '__other__'
const MAX_VISIBLE_SLICES = 5

const chartEl = ref<HTMLDivElement | null>(null)
const isVisible = ref(false)
const showAllRegions = ref(false)
const hoveredItem = ref<{ region: string; label: string; count: number } | null>(null)
const chartError = ref<string | null>(null)

let chartInstance: EChartsInstanceLike | null = null
let stopVisibilityObserver: (() => void) | null = null
let stopResizeObserver: (() => void) | null = null
let disposed = false

const normalizedItems = computed(() =>
  props.items
    .filter((item) => Number.isFinite(item.count) && item.count > 0)
    .map((item, idx) => ({
      ...item,
      resolvedColor: getRegionColor(item.region, idx, item.color),
    })),
)

const isHighCardinality = computed(() => normalizedItems.value.length > MAX_VISIBLE_SLICES)

const displayItems = computed(() => {
  if (!isHighCardinality.value || showAllRegions.value) {
    return normalizedItems.value
  }
  const head = normalizedItems.value.slice(0, MAX_VISIBLE_SLICES - 1)
  const tail = normalizedItems.value.slice(MAX_VISIBLE_SLICES - 1)
  const tailSum = tail.reduce((acc, item) => acc + item.count, 0)
  return [
    ...head,
    {
      region: OTHER_REGION_KEY,
      label: '其他',
      count: tailSum,
      color: '#CBD5E1',
      resolvedColor: '#94A3B8',
    },
  ]
})

const totalCount = computed(() =>
  normalizedItems.value.reduce((acc, item) => acc + item.count, 0),
)

const activeItem = computed(() => {
  if (hoveredItem.value) return hoveredItem.value
  if (props.activeRegion) {
    const found = normalizedItems.value.find((i) => i.region === props.activeRegion)
    if (found) return found
  }
  return null
})

const centerCount = computed(() => (activeItem.value ? activeItem.value.count : totalCount.value))
const centerLabel = computed(() =>
  activeItem.value ? activeItem.value.label : props.totalLabel || '实例',
)

function buildOption(): Record<string, unknown> {
  const reducedMotion = prefersReducedMotion()
  return {
    animation: !reducedMotion,
    animationDuration: reducedMotion ? 0 : 260,
    animationDurationUpdate: reducedMotion ? 0 : 200,
    tooltip: {
      show: true,
      trigger: 'item',
      backgroundColor: '#111827',
      borderColor: '#111827',
      borderWidth: 0,
      borderRadius: 8,
      padding: [6, 10],
      textStyle: { color: '#FFFFFF', fontSize: 13 },
      formatter: (params: unknown) => {
        const p = params as { name?: string; value?: number; percent?: number; data?: { region?: string } }
        const safeName = escapeHtml(String(p.name ?? ''))
        const safeRegion =
          p.data?.region && p.data.region !== OTHER_REGION_KEY
            ? ` (${escapeHtml(String(p.data.region))})`
            : ''
        const safeVal = escapeHtml(String(p.value ?? 0))
        const safePercent = escapeHtml(String(p.percent ?? 0))
        return `${safeName}${safeRegion}: <strong>${safeVal}</strong> (${safePercent}%)`
      },
    },
    series: [
      {
        name: '资源分布',
        type: 'pie',
        animation: !reducedMotion,
        animationDuration: reducedMotion ? 0 : 260,
        animationDurationUpdate: reducedMotion ? 0 : 200,
        radius: ['64%', '94%'],
        center: ['50%', '50%'],
        avoidLabelOverlap: false,
        padAngle: 0,
        itemStyle: {
          borderColor: '#FFFFFF',
          borderWidth: 3,
        },
        label: { show: false },
        labelLine: { show: false },
        selectedMode: 'single',
        selectedOffset: 3,
        emphasis: {
          scale: true,
          scaleSize: 3,
        },
        data: displayItems.value.map((item) => ({
          name: item.label,
          value: item.count,
          region: item.region,
          count: item.count,
          selected: props.activeRegion === item.region,
          itemStyle: {
            color: item.resolvedColor,
            opacity:
              props.activeRegion && props.activeRegion !== item.region && item.region !== OTHER_REGION_KEY
                ? 0.45
                : 1,
          },
        })),
      },
    ],
  }
}

async function renderChart() {
  if (
    disposed ||
    !isVisible.value ||
    !chartEl.value ||
    normalizedItems.value.length === 0 ||
    props.loading
  ) {
    return
  }
  try {
    chartError.value = null
    if (!chartInstance) {
      const echarts = await loadECharts()
      if (disposed || !chartEl.value) return
      if (!chartInstance) {
        chartInstance = echarts.init(chartEl.value) as unknown as EChartsInstanceLike
        chartInstance.on?.('mouseover', (params) => {
          const region = params.data?.region
          const count = params.data?.count
          const name = params.data?.name
          if (region && typeof count === 'number' && name) {
            hoveredItem.value = { region, label: name, count }
          }
        })
        chartInstance.on?.('mouseout', () => {
          hoveredItem.value = null
        })
        chartInstance.on?.('click', (params) => {
          const region = params.data?.region
          if (!region) return
          if (region === OTHER_REGION_KEY) {
            showAllRegions.value = true
            return
          }
          emit('select-region', props.activeRegion === region ? null : region)
        })
      }
    }
    chartInstance.setOption(buildOption(), true)
  } catch {
    chartError.value = '地区分布图表加载失败，请重试'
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

function handleLegendHover(item: { region: string; label: string; count: number } | null) {
  hoveredItem.value = item
  if (!chartInstance?.dispatchAction) return
  if (item) {
    chartInstance.dispatchAction({ type: 'highlight', name: item.label })
  } else {
    chartInstance.dispatchAction({ type: 'downplay' })
  }
}

function handleLegendClick(region: string) {
  if (region === OTHER_REGION_KEY) {
    showAllRegions.value = !showAllRegions.value
    return
  }
  emit('select-region', props.activeRegion === region ? null : region)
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
  () => [props.items, props.loading, props.activeRegion, showAllRegions.value],
  async () => {
    if (normalizedItems.value.length === 0 || props.loading) {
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
  <div class="cp-region-donut" :aria-busy="loading ? 'true' : 'false'">
    <div v-if="loading" class="cp-region-donut-skeleton">
      <div class="cp-skeleton-chart cp-donut-skeleton-circle" />
      <div class="cp-donut-skeleton-legend">
        <div class="cp-skeleton-line" style="width: 110px" />
        <div class="cp-skeleton-line" style="width: 96px" />
        <div class="cp-skeleton-line" style="width: 88px" />
      </div>
    </div>

    <div
      v-else-if="chartError"
      class="cp-donut-error"
      role="alert"
      data-testid="region-donut-error"
    >
      <p class="cp-donut-error-msg">{{ chartError }}</p>
      <button type="button" class="cp-btn cp-btn-sm" @click="handleRetry">重试</button>
    </div>

    <div
      v-else-if="normalizedItems.length === 0"
      class="cp-donut-empty"
      data-testid="region-donut-empty"
    >
      {{ emptyText }}
    </div>

    <div v-else class="cp-region-donut-body">
      <div class="cp-donut-stage">
        <div
          ref="chartEl"
          class="cp-donut-canvas"
          role="img"
          :aria-label="`地区资源分布，共 ${totalCount} ${totalLabel}`"
        />
        <div class="cp-donut-center" aria-hidden="true">
          <strong class="cp-donut-center-value cp-num">{{ centerCount }}</strong>
          <span class="cp-donut-center-label">{{ centerLabel }}</span>
        </div>
      </div>

      <div class="cp-donut-legend-col">
        <ul class="cp-donut-legend" role="list">
          <li v-for="item in displayItems" :key="item.region" class="cp-donut-legend-item">
            <button
              type="button"
              class="cp-donut-legend-btn"
              :class="{ 'is-active': activeRegion === item.region }"
              :aria-pressed="item.region !== OTHER_REGION_KEY ? activeRegion === item.region : undefined"
              :title="
                item.region !== OTHER_REGION_KEY && item.region !== item.label
                  ? `${item.label} (${item.region})：${item.count}`
                  : `${item.label}：${item.count}`
              "
              @mouseenter="handleLegendHover(item)"
              @mouseleave="handleLegendHover(null)"
              @focus="handleLegendHover(item)"
              @blur="handleLegendHover(null)"
              @click="handleLegendClick(item.region)"
            >
              <span class="cp-donut-legend-left">
                <span
                  class="cp-donut-dot"
                  :style="{ backgroundColor: item.resolvedColor }"
                  aria-hidden="true"
                />
                <span class="cp-donut-name-stack">
                  <span class="cp-donut-name">{{ item.label }}</span>
                  <span
                    v-if="item.region !== OTHER_REGION_KEY && item.region !== item.label"
                    class="cp-donut-code"
                  >
                    {{ item.region }}
                  </span>
                </span>
              </span>
              <span class="cp-donut-count cp-num">{{ item.count }}</span>
            </button>
          </li>
        </ul>

        <button
          v-if="isHighCardinality"
          type="button"
          class="cp-donut-expand-btn"
          @click="showAllRegions = !showAllRegions"
        >
          {{ showAllRegions ? '收起地区列表' : `查看全部 ${normalizedItems.length} 个地区` }}
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.cp-region-donut {
  width: 100%;
}

.cp-region-donut-body {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.cp-donut-stage {
  position: relative;
  width: 196px;
  height: 196px;
  flex-shrink: 0;
}

.cp-donut-canvas {
  width: 196px;
  height: 196px;
}

@media (min-width: 1440px) {
  .cp-region-donut-body {
    gap: 20px;
  }

  .cp-donut-stage,
  .cp-donut-canvas {
    width: 220px;
    height: 220px;
  }
}

.cp-donut-center {
  position: absolute;
  inset: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  pointer-events: none;
  padding: 0 24px;
  text-align: center;
}

.cp-donut-center-value {
  font-size: 36px;
  line-height: 42px;
  font-weight: 700;
  color: var(--cp-text, #080b0d);
  font-variant-numeric: tabular-nums;
}

.cp-donut-center-label {
  font-size: 14px;
  line-height: 20px;
  color: var(--cp-text-muted, #526176);
  max-width: 120px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cp-donut-legend-col {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.cp-donut-legend {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.cp-donut-legend-item {
  width: 100%;
}

.cp-donut-legend-btn {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 6px 8px;
  border: 1px solid transparent;
  border-radius: 10px;
  background: transparent;
  color: var(--cp-text, #080b0d);
  font-size: 15px;
  cursor: pointer;
  text-align: left;
  transition: background-color 120ms ease, border-color 120ms ease;
}

.cp-donut-legend-btn:hover {
  background: var(--cp-surface-muted, #f4f6f9);
}

.cp-donut-legend-btn.is-active {
  background: var(--cp-primary-bg, #d5fbef);
  border-color: var(--cp-primary, #005747);
  color: var(--cp-primary-hover, #004c3e);
}

.cp-donut-legend-left {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.cp-donut-dot {
  width: 10px;
  height: 10px;
  border-radius: 999px;
  flex-shrink: 0;
}

.cp-donut-name-stack {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.cp-donut-name {
  font-weight: 500;
  line-height: 20px;
  white-space: nowrap;
}

.cp-donut-code {
  font-size: 11px;
  line-height: 14px;
  color: var(--cp-text-muted, #526176);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.cp-donut-count {
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  color: var(--cp-text, #080b0d);
  flex-shrink: 0;
}

.cp-donut-expand-btn {
  align-self: flex-start;
  padding: 4px 8px;
  border: 0;
  background: transparent;
  color: var(--cp-primary, #005747);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
}

.cp-donut-empty {
  min-height: 224px;
  display: flex;
  align-items: center;
  justify-content: center;
  border: 1px dashed var(--cp-border, #d5dfe9);
  border-radius: 12px;
  background: var(--cp-surface-muted, #f4f6f9);
  color: var(--cp-text-muted, #526176);
  font-size: 14px;
}

.cp-donut-error {
  min-height: 224px;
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

.cp-donut-error-msg {
  margin: 0;
  font-size: 14px;
  color: var(--cp-danger, #b4232e);
}

.cp-region-donut-skeleton {
  display: flex;
  align-items: center;
  gap: 24px;
  min-height: 224px;
}

.cp-donut-skeleton-circle {
  width: 200px;
  height: 200px;
  border-radius: 999px;
  flex-shrink: 0;
}

.cp-donut-skeleton-legend {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

@media (max-width: 1180px) {
  .cp-region-donut-body {
    flex-direction: column;
    align-items: center;
  }

  .cp-donut-legend-col {
    width: 100%;
  }
}

@media (max-width: 1023px) {
  .cp-donut-legend-btn,
  .cp-donut-expand-btn {
    min-height: 40px;
    min-width: 40px;
  }
}

@media (max-width: 767px) {
  .cp-donut-legend-btn,
  .cp-donut-expand-btn {
    min-height: 44px;
    min-width: 44px;
  }
}
</style>
