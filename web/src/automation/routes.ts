import type { RouteRecordRaw } from 'vue-router'
import { ALL_ROLES } from '@/shell/nav'

export const automationRoutes: RouteRecordRaw[] = [
  {
    path: '/automation/schedules',
    name: 'automation-schedules',
    component: () => import('./views/SchedulesView.vue'),
    meta: { title: '定时与到期策略', roles: ALL_ROLES },
  },
  {
    path: '/automation/snapshot-policies',
    name: 'automation-snapshot-policies',
    component: () => import('./views/SnapshotPoliciesView.vue'),
    meta: { title: '自动快照策略', roles: ALL_ROLES },
  },
  {
    path: '/automation/ip-rotation',
    name: 'automation-ip-rotation',
    component: () => import('./views/IpRotationView.vue'),
    meta: { title: '自动换 IP 策略', roles: ALL_ROLES },
  },
  {
    path: '/automation/locks',
    name: 'automation-locks',
    component: () => import('./views/LocksView.vue'),
    meta: { title: '人工停机与维护锁', roles: ALL_ROLES },
  },
  {
    path: '/automation/jobs',
    name: 'automation-jobs',
    component: () => import('./views/JobsView.vue'),
    meta: { title: '持久化任务队列', roles: ALL_ROLES },
  },
  {
    path: '/automation/jobs/:id',
    name: 'automation-job-detail',
    component: () => import('./views/JobDetailView.vue'),
    meta: { title: '任务详情', roles: ALL_ROLES },
  },
]
