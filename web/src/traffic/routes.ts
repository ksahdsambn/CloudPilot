import type { RouteRecordRaw } from 'vue-router'
import { ADMIN_ONLY, ALL_ROLES } from '@/shell/nav'

export const trafficRoutes: RouteRecordRaw[] = [
  {
    path: '/traffic',
    name: 'traffic',
    component: () => import('./views/TrafficOverviewView.vue'),
    meta: { title: '流量总览', roles: ALL_ROLES },
  },
  {
    path: '/traffic/pools',
    name: 'traffic-pools',
    component: () => import('./views/TrafficPoolsView.vue'),
    meta: { title: '共享流量池', roles: ADMIN_ONLY },
  },
  {
    path: '/traffic/pools/:id',
    name: 'traffic-pool-detail',
    component: () => import('./views/TrafficPoolDetailView.vue'),
    meta: { title: '共享流量池账本', roles: ADMIN_ONLY },
  },
  {
    path: '/traffic/rules',
    name: 'traffic-rules',
    component: () => import('./views/TrafficRulesView.vue'),
    meta: { title: '多级流量策略', roles: ALL_ROLES },
  },
  {
    path: '/traffic/breakers',
    name: 'traffic-breakers',
    component: () => import('./views/TrafficBreakersView.vue'),
    meta: { title: '熔断锁管理', roles: ALL_ROLES },
  },
  {
    path: '/traffic/countdowns',
    name: 'traffic-countdowns',
    component: () => import('./views/TrafficCountdownsView.vue'),
    meta: { title: '待销毁倒计时', roles: ALL_ROLES },
  },
]
