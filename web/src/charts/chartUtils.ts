export interface TrafficTrendPoint {
  label: string
  timestamp?: string
  bytesIn: number | null
  bytesOut: number | null
  totalBytes?: number | null
  isForecast?: boolean
  qualityLabel?: string
  isLegacyTotalOnly?: boolean
}

export interface RegionDonutItem {
  region: string
  label: string
  count: number
  color?: string
}

export interface CostBarItem {
  label: string
  amount: number | null
  currency: string
  formatted?: string
}

export const REGION_DONUT_PALETTE = [
  '#00967F',
  '#909AFF',
  '#FFCA97',
  '#00BF82',
  '#526176',
  '#FF9900',
  '#005747',
  '#6366F1',
] as const

const FIXED_REGION_COLORS: Record<string, string> = {
  'ap-northeast-1': '#00967F',
  'ap-southeast-1': '#909AFF',
  'ap-northeast-2': '#FFCA97',
}

export function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

export function getRegionColor(region: string, _index = 0, customColor?: string): string {
  if (customColor) return customColor
  const key = region.trim().toLowerCase()
  const fixed = FIXED_REGION_COLORS[key]
  if (fixed) return fixed
  let hash = 0
  for (let i = 0; i < key.length; i++) {
    hash = (hash * 31 + key.charCodeAt(i)) >>> 0
  }
  return REGION_DONUT_PALETTE[hash % REGION_DONUT_PALETTE.length] ?? '#526176'
}

export function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value)
}

export function formatBinaryBytes(bytes: number | null | undefined, unitMode: 'auto' | 'bytes' = 'auto'): string {
  if (!isFiniteNumber(bytes)) return '—'
  if (unitMode === 'bytes') {
    return `${Math.round(bytes).toLocaleString('en-US')} B`
  }
  if (bytes === 0) return '0 B'
  const sign = bytes < 0 ? '-' : ''
  const abs = Math.abs(bytes)
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] as const
  let idx = 0
  let val = abs
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  const unit = units[idx] ?? 'B'
  if (idx === 0) {
    return `${sign}${Math.round(val)} ${unit}`
  }
  const decimals = val >= 100 ? 0 : val >= 10 ? 1 : 2
  return `${sign}${Number(val.toFixed(decimals))} ${unit}`
}

export function formatAxisBinaryBytes(bytes: number, unitMode: 'auto' | 'bytes' = 'auto'): string {
  if (!Number.isFinite(bytes)) return ''
  if (unitMode === 'bytes') return `${Math.round(bytes)} B`
  if (bytes === 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] as const
  let idx = 0
  let val = Math.abs(bytes)
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  const unit = units[idx] ?? 'B'
  const rounded = idx === 0 ? Math.round(val) : Number(val.toFixed(val >= 10 ? 0 : 1))
  return `${bytes < 0 ? '-' : ''}${rounded} ${unit}`
}

export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false
  }
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

export function observeElementVisibility(
  el: HTMLElement,
  onVisible: () => void,
): () => void {
  if (typeof window === 'undefined' || typeof IntersectionObserver === 'undefined') {
    onVisible()
    return () => {}
  }
  let done = false
  const observer = new IntersectionObserver(
    (entries) => {
      if (done) return
      for (const entry of entries) {
        if (entry.isIntersecting || entry.intersectionRatio > 0) {
          done = true
          observer.disconnect()
          onVisible()
          break
        }
      }
    },
    { threshold: 0.01 },
  )
  observer.observe(el)
  return () => {
    done = true
    observer.disconnect()
  }
}

export function observeElementResize(
  el: HTMLElement,
  onResize: () => void,
): () => void {
  if (typeof window === 'undefined') return () => {}
  if (typeof ResizeObserver !== 'undefined') {
    const observer = new ResizeObserver(() => {
      onResize()
    })
    observer.observe(el)
    return () => observer.disconnect()
  }
  window.addEventListener('resize', onResize)
  return () => window.removeEventListener('resize', onResize)
}
