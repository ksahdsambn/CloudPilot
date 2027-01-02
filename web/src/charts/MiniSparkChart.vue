<script lang="ts">
let sparkSeq = 0
</script>

<script setup lang="ts">
import { computed } from 'vue'
import { isFiniteNumber } from './chartUtils'

const props = withDefaults(
  defineProps<{
    values: Array<number | null>
    variant: 'line-mint' | 'line-emerald' | 'line-amber' | 'bar-purple'
    height?: number
    label?: string
  }>(),
  {
    height: 44,
    label: '迷你趋势图',
  },
)

const instanceId = ++sparkSeq
const gradId = `cp-spark-grad-${instanceId}`

const VIEW_WIDTH = 96
const VIEW_HEIGHT = 44
const PAD_X = 3
const PAD_Y = 5

const validPoints = computed(() =>
  props.values.filter((v): v is number => isFiniteNumber(v)),
)

const isBar = computed(() => props.variant === 'bar-purple')

const shouldRender = computed(() =>
  isBar.value ? validPoints.value.length >= 1 : validPoints.value.length >= 2,
)

const strokeColor = computed(() => {
  switch (props.variant) {
    case 'line-mint':
      return '#45EBA5'
    case 'line-emerald':
      return '#00BF82'
    case 'line-amber':
      return '#FF9900'
    case 'bar-purple':
      return '#909AFF'
  }
})

const fillStops = computed(() => {
  switch (props.variant) {
    case 'line-mint':
      return { top: 'rgba(69, 235, 165, 0.28)', bottom: 'rgba(69, 235, 165, 0.02)' }
    case 'line-emerald':
      return { top: 'rgba(0, 191, 130, 0.22)', bottom: 'rgba(0, 191, 130, 0.02)' }
    case 'line-amber':
      return { top: 'rgba(255, 153, 0, 0.20)', bottom: 'rgba(255, 153, 0, 0.02)' }
    default:
      return { top: 'rgba(144, 154, 255, 0.22)', bottom: 'rgba(144, 154, 255, 0.02)' }
  }
})

interface Pt {
  x: number
  y: number
}

const lineSegments = computed(() => {
  if (isBar.value || !shouldRender.value) return [] as Array<{ linePath: string; areaPath: string }>
  const vals = validPoints.value
  const minVal = Math.min(...vals)
  const maxVal = Math.max(...vals)
  const span = maxVal - minVal
  const totalSlots = Math.max(props.values.length - 1, 1)
  const drawW = VIEW_WIDTH - PAD_X * 2
  const drawH = VIEW_HEIGHT - PAD_Y * 2

  const segments: Pt[][] = []
  let current: Pt[] = []

  props.values.forEach((v, idx) => {
    if (!isFiniteNumber(v)) {
      if (current.length > 0) {
        segments.push(current)
        current = []
      }
      return
    }
    const x = PAD_X + (idx / totalSlots) * drawW
    const ratio = span === 0 ? 0.5 : (v - minVal) / span
    const y = VIEW_HEIGHT - PAD_Y - ratio * drawH
    current.push({ x, y })
  })
  if (current.length > 0) {
    segments.push(current)
  }

  return segments
    .filter((seg) => seg.length >= 2)
    .map((seg) => {
      const first = seg[0]!
      const last = seg[seg.length - 1]!
      let d = `M ${first.x.toFixed(2)} ${first.y.toFixed(2)}`
      for (let i = 1; i < seg.length; i++) {
        const prev = seg[i - 1]!
        const curr = seg[i]!
        const midX = ((prev.x + curr.x) / 2).toFixed(2)
        d += ` C ${midX} ${prev.y.toFixed(2)}, ${midX} ${curr.y.toFixed(2)}, ${curr.x.toFixed(2)} ${curr.y.toFixed(2)}`
      }
      const baseY = (VIEW_HEIGHT - 1).toFixed(2)
      const areaPath = `${d} L ${last.x.toFixed(2)} ${baseY} L ${first.x.toFixed(2)} ${baseY} Z`
      return { linePath: d, areaPath }
    })
})

const barRects = computed(() => {
  if (!isBar.value || !shouldRender.value) {
    return [] as Array<{ x: number; y: number; width: number; height: number; radius: number }>
  }
  const vals = validPoints.value
  const maxVal = Math.max(...vals, 0)
  const count = props.values.length
  const drawW = VIEW_WIDTH - PAD_X * 2
  const drawH = VIEW_HEIGHT - PAD_Y * 2
  const gap = Math.max(3, Math.min(6, drawW / Math.max(count * 3, 1)))
  const barW = Math.max(4, Math.min(10, (drawW - gap * Math.max(count - 1, 0)) / Math.max(count, 1)))
  const totalWidth = count * barW + Math.max(count - 1, 0) * gap
  const startX = VIEW_WIDTH - PAD_X - totalWidth

  return props.values.flatMap((v, idx) => {
    if (!isFiniteNumber(v)) return []
    const normalized = maxVal <= 0 ? 0.15 : Math.max(0.12, Math.abs(v) / maxVal)
    const h = Math.max(4, normalized * drawH)
    const x = startX + idx * (barW + gap)
    const y = VIEW_HEIGHT - PAD_Y - h
    return [
      {
        x: Number(x.toFixed(2)),
        y: Number(y.toFixed(2)),
        width: Number(barW.toFixed(2)),
        height: Number(h.toFixed(2)),
        radius: Number(Math.min(3, barW / 2).toFixed(2)),
      },
    ]
  })
})
</script>

<template>
  <div
    class="cp-mini-spark"
    :style="{ height: `${height}px` }"
    :aria-hidden="shouldRender ? undefined : 'true'"
  >
    <svg
      v-if="shouldRender"
      class="cp-mini-spark-svg"
      :viewBox="`0 0 ${VIEW_WIDTH} ${VIEW_HEIGHT}`"
      preserveAspectRatio="none"
      role="img"
      :aria-label="label"
    >
      <defs>
        <linearGradient :id="gradId" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" :stop-color="fillStops.top" />
          <stop offset="100%" :stop-color="fillStops.bottom" />
        </linearGradient>
      </defs>

      <template v-if="isBar">
        <rect
          v-for="(bar, idx) in barRects"
          :key="idx"
          :x="bar.x"
          :y="bar.y"
          :width="bar.width"
          :height="bar.height"
          :rx="bar.radius"
          :ry="bar.radius"
          :fill="idx === barRects.length - 1 ? '#8585FF' : '#909AFF'"
        />
      </template>

      <template v-else>
        <path
          v-for="(seg, idx) in lineSegments"
          :key="`area-${idx}`"
          :d="seg.areaPath"
          :fill="`url(#${gradId})`"
        />
        <path
          v-for="(seg, idx) in lineSegments"
          :key="`line-${idx}`"
          :d="seg.linePath"
          fill="none"
          :stroke="strokeColor"
          stroke-width="2.5"
          stroke-linecap="round"
          stroke-linejoin="round"
        />
      </template>
    </svg>
  </div>
</template>

<style scoped>
.cp-mini-spark {
  width: 96px;
  min-width: 72px;
  flex-shrink: 0;
  display: flex;
  align-items: flex-end;
  justify-content: flex-end;
}

.cp-mini-spark-svg {
  width: 100%;
  height: 100%;
  display: block;
  overflow: visible;
}
</style>
