import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { loadECharts } from '../echarts'
import { getRegionColor } from '../chartUtils'
import CostBarChart from '../CostBarChart.vue'
import MiniSparkChart from '../MiniSparkChart.vue'
import RegionDonutChart from '../RegionDonutChart.vue'
import TrafficTrendChart from '../TrafficTrendChart.vue'

const mockSetOption = vi.fn()
const mockResize = vi.fn()
const mockDispose = vi.fn()
const mockOn = vi.fn()
const mockDispatchAction = vi.fn()
const mockInit = vi.fn(() => ({
  setOption: mockSetOption,
  resize: mockResize,
  dispose: mockDispose,
  on: mockOn,
  dispatchAction: mockDispatchAction,
}))

vi.mock('echarts/core', () => ({
  use: vi.fn(),
  init: (...args: unknown[]) => mockInit(...(args as [])),
}))

describe('Charts Module & Components (C06)', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'IntersectionObserver',
      class {
        private cb: (entries: Array<{ isIntersecting: boolean; intersectionRatio: number }>) => void
        constructor(cb: (entries: Array<{ isIntersecting: boolean; intersectionRatio: number }>) => void) {
          this.cb = cb
        }
        observe() {
          this.cb([{ isIntersecting: true, intersectionRatio: 1 }])
        }
        disconnect() {}
      },
    )
    mockSetOption.mockClear()
    mockResize.mockClear()
    mockDispose.mockClear()
    mockOn.mockClear()
    mockDispatchAction.mockClear()
    mockInit.mockClear()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('echarts.ts dynamically loads and registers PieChart, LineChart, BarChart and CanvasRenderer', async () => {
    const core = await import('echarts/core')
    const charts = await import('echarts/charts')
    const renderers = await import('echarts/renderers')

    const echarts = await loadECharts()
    expect(echarts).toBeDefined()
    expect(core.use).toHaveBeenCalledWith(
      expect.arrayContaining([
        charts.LineChart,
        charts.BarChart,
        charts.PieChart,
        renderers.CanvasRenderer,
      ]),
    )
  })

  it('TrafficTrendChart keeps connectNulls: false across null gaps, preserves real zeros, shows symbol on single point, and toggles data table', async () => {
    const wrapper = mount(TrafficTrendChart, {
      props: {
        points: [
          { label: '01-01', bytesIn: 1024, bytesOut: 512 },
          { label: '01-02', bytesIn: null, bytesOut: null, qualityLabel: '采样缺失' },
          { label: '01-03', bytesIn: 0, bytesOut: 0 },
          { label: '01-04', bytesIn: null, bytesOut: null, totalBytes: 4096, isLegacyTotalOnly: true },
        ],
      },
    })
    await flushPromises()

    expect(mockSetOption).toHaveBeenCalled()
    const option = mockSetOption.mock.calls[0]?.[0] as {
      series: Array<{ name: string; connectNulls: boolean; data: Array<number | null> }>
    }
    const inbound = option.series.find((s) => s.name === '入站')
    const outbound = option.series.find((s) => s.name === '出站')
    const legacy = option.series.find((s) => s.name === '合计（旧口径）')
    expect(inbound?.connectNulls).toBe(false)
    expect(inbound?.data).toEqual([1024, null, 0, null])
    expect(outbound?.data).toEqual([512, null, 0, null])
    expect(legacy?.data).toEqual([null, null, null, 4096])

    // Toggle data table
    await wrapper.find('.cp-table-toggle-btn').trigger('click')
    expect(wrapper.find('.cp-chart-data-table').exists()).toBe(true)
    expect(wrapper.find('.cp-chart-data-table').text()).toContain('采样缺失')
    wrapper.unmount()
    expect(mockDispose).toHaveBeenCalled()

    // Single valid point shows symbol
    mockSetOption.mockClear()
    const singleWrapper = mount(TrafficTrendChart, {
      props: {
        points: [{ label: '01-01', bytesIn: 2048, bytesOut: 1024 }],
      },
    })
    await flushPromises()
    const singleOpt = mockSetOption.mock.calls[0]?.[0] as {
      series: Array<{ showSymbol: boolean }>
    }
    expect(singleOpt.series[0]?.showSymbol).toBe(true)
    singleWrapper.unmount()

    // Empty state
    const emptyWrapper = mount(TrafficTrendChart, {
      props: { points: [], emptyText: '当前范围暂无采样' },
    })
    expect(emptyWrapper.find('[data-testid="traffic-chart-empty"]').text()).toContain('当前范围暂无采样')
    emptyWrapper.unmount()
  })

  it('RegionDonutChart displays center count, emits select-region, and collapses high-cardinality regions into 其他', async () => {
    const wrapper = mount(RegionDonutChart, {
      props: {
        items: [
          { region: 'ap-northeast-1', label: '东京', count: 12 },
          { region: 'ap-southeast-1', label: '新加坡', count: 8 },
          { region: 'ap-northeast-2', label: '首尔', count: 4 },
          { region: 'us-east-1', label: '弗吉尼亚', count: 3 },
          { region: 'us-west-2', label: '俄勒冈', count: 2 },
          { region: 'eu-west-1', label: '爱尔兰', count: 1 },
        ],
        totalLabel: '实例',
      },
    })
    await flushPromises()

    expect(wrapper.find('.cp-donut-center-value').text()).toBe('30')
    expect(wrapper.find('.cp-donut-center-label').text()).toBe('实例')
    expect(wrapper.text()).toContain('其他')

    await wrapper.find('.cp-donut-legend-btn').trigger('click')
    expect(wrapper.emitted('select-region')).toEqual([['ap-northeast-1']])
    wrapper.unmount()
  })

  it('MiniSparkChart renders line/bar variants, splits SVG across null gaps, and stays blank when points are insufficient', () => {
    const lineWrapper = mount(MiniSparkChart, {
      props: {
        values: [10, 20, null, 30, 40],
        variant: 'line-emerald',
      },
    })
    expect(lineWrapper.find('svg').exists()).toBe(true)
    // Two separate segments across the null gap => 2 line paths + 2 area paths
    expect(lineWrapper.findAll('path')).toHaveLength(4)
    lineWrapper.unmount()

    const barWrapper = mount(MiniSparkChart, {
      props: {
        values: [5, 12, 8],
        variant: 'bar-purple',
      },
    })
    expect(barWrapper.findAll('rect')).toHaveLength(3)
    barWrapper.unmount()

    const blankWrapper = mount(MiniSparkChart, {
      props: {
        values: [10],
        variant: 'line-mint',
      },
    })
    expect(blankWrapper.find('svg').exists()).toBe(false)
    expect(blankWrapper.attributes('aria-hidden')).toBe('true')
    blankWrapper.unmount()
  })

  it('CostBarChart handles positive/negative values, empty state, and data table toggle', async () => {
    const wrapper = mount(CostBarChart, {
      props: {
        items: [
          { label: '12-30', amount: 12.5, currency: 'USD' },
          { label: '12-31', amount: -2.0, currency: 'USD' },
        ],
      },
    })
    await flushPromises()

    expect(mockSetOption).toHaveBeenCalled()
    await wrapper.find('.cp-table-toggle-btn').trigger('click')
    expect(wrapper.find('.cp-chart-data-table').text()).toContain('USD 12.50')
    wrapper.unmount()

    const emptyWrapper = mount(CostBarChart, {
      props: { items: [], emptyText: '暂无每日费用数据' },
    })
    expect(emptyWrapper.find('[data-testid="cost-chart-empty"]').text()).toContain('暂无每日费用数据')
    emptyWrapper.unmount()
  })

  it('W1-05 & W1-10: escapes HTML tooltips, maps region colors stably by code, catches init failures, keeps threshold markLine when inbound toggled off, and hides tooltip on Escape', async () => {
    // Deterministic region color independent of sort index
    expect(getRegionColor('ap-northeast-1', 5)).toBe('#00967F')
    expect(getRegionColor('ap-southeast-1', 0)).toBe('#909AFF')
    expect(getRegionColor('ap-northeast-2', 1)).toBe('#FFCA97')
    expect(getRegionColor('eu-central-1', 0)).toBe(getRegionColor('eu-central-1', 4))

    // Tooltip HTML escaping in CostBarChart & RegionDonutChart
    mockSetOption.mockClear()
    const costWrapper = mount(CostBarChart, {
      props: {
        items: [{ label: '<img src=x onerror=alert(1)>', amount: 12, currency: 'USD', formatted: '<b>$12</b>' }],
      },
    })
    await flushPromises()
    const costOpt = mockSetOption.mock.calls[0]?.[0] as {
      tooltip: { formatter: (params: unknown) => string }
    }
    const costHtml = costOpt.tooltip.formatter([{ dataIndex: 0 }])
    expect(costHtml).not.toContain('<img')
    expect(costHtml).toContain('&lt;img src=x onerror=alert(1)&gt;')
    expect(costHtml).not.toContain('<b>$12</b>')
    expect(costHtml).toContain('&lt;b&gt;$12&lt;/b&gt;')
    costWrapper.unmount()

    mockSetOption.mockClear()
    const donutWrapper = mount(RegionDonutChart, {
      props: {
        items: [{ region: '<script>x</script>', label: '<svg onload=1>', count: 5 }],
      },
    })
    await flushPromises()
    const donutOpt = mockSetOption.mock.calls[0]?.[0] as {
      tooltip: { formatter: (params: unknown) => string }
    }
    const donutHtml = donutOpt.tooltip.formatter({
      name: '<svg onload=1>',
      value: 5,
      percent: 100,
      data: { region: '<script>x</script>' },
    })
    expect(donutHtml).not.toContain('<svg')
    expect(donutHtml).not.toContain('<script>')
    expect(donutHtml).toContain('&lt;svg onload=1&gt;')
    expect(donutHtml).toContain('&lt;script&gt;x&lt;/script&gt;')
    donutWrapper.unmount()

    // Threshold markLine stays visible when inbound series is toggled off + Escape calls hideTip
    mockSetOption.mockClear()
    mockDispatchAction.mockClear()
    const trendWrapper = mount(TrafficTrendChart, {
      props: {
        points: [
          { label: '01-01', bytesIn: 1024, bytesOut: 2048 },
          { label: '01-02', bytesIn: 2048, bytesOut: 4096 },
        ],
        thresholdBytes: 8192,
      },
    })
    await flushPromises()
    // Toggle off inbound series
    const inboundBtn = trendWrapper.findAll('.cp-legend-btn')[0]!
    await inboundBtn.trigger('click')
    await flushPromises()
    const latestTrendOpt = mockSetOption.mock.calls[mockSetOption.mock.calls.length - 1]?.[0] as {
      series: Array<{ name: string; markLine?: { data: Array<{ yAxis: number }> } }>
    }
    expect(latestTrendOpt.series.some((s) => s.markLine?.data?.[0]?.yAxis === 8192)).toBe(true)

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    expect(mockDispatchAction).toHaveBeenCalledWith({ type: 'hideTip' })
    trendWrapper.unmount()

    // Error fallback when ECharts init rejects/throws
    mockInit.mockImplementationOnce(() => {
      throw new Error('Chunk load failed')
    })
    const errDonut = mount(RegionDonutChart, {
      props: { items: [{ region: 'ap-northeast-1', label: '东京', count: 3 }] },
    })
    await flushPromises()
    expect(errDonut.find('[data-testid="region-donut-error"]').exists()).toBe(true)
    errDonut.unmount()

    mockInit.mockImplementationOnce(() => {
      throw new Error('Chunk load failed')
    })
    const errCost = mount(CostBarChart, {
      props: { items: [{ label: '01-01', amount: 1, currency: 'USD' }] },
    })
    await flushPromises()
    expect(errCost.find('[data-testid="cost-chart-error"]').exists()).toBe(true)
    errCost.unmount()
  })
})
