import type { EChartsCoreOption } from 'echarts/core'

export type { EChartsCoreOption }

/**
 * Dynamically imports tree-shaken ECharts core + renderers so ECharts is never
 * bundled into the initial entry chunk (PERF-01).
 */
export async function loadECharts() {
  const [
    echarts,
    { LineChart, BarChart, PieChart },
    {
      GridComponent,
      TooltipComponent,
      LegendComponent,
      DataZoomComponent,
      MarkLineComponent,
      MarkAreaComponent,
    },
    { CanvasRenderer },
  ] = await Promise.all([
    import('echarts/core'),
    import('echarts/charts'),
    import('echarts/components'),
    import('echarts/renderers'),
  ])

  echarts.use([
    LineChart,
    BarChart,
    PieChart,
    GridComponent,
    TooltipComponent,
    LegendComponent,
    DataZoomComponent,
    MarkLineComponent,
    MarkAreaComponent,
    CanvasRenderer,
  ])

  return echarts
}
