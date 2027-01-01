import type { RouteRecordRaw } from 'vue-router'
import { ADMIN_ONLY, ALL_ROLES } from '@/shell/nav'

export const consoleRoutes: RouteRecordRaw[] = [
  {
    path: '/overview',
    name: 'overview',
    component: () => import('./views/OverviewView.vue'),
    meta: { title: '总览', roles: ALL_ROLES },
  },
  {
    path: '/search',
    name: 'search',
    component: () => import('./views/SearchView.vue'),
    meta: { title: '全局搜索', roles: ALL_ROLES },
  },
  {
    path: '/cost',
    name: 'cost',
    component: () => import('./views/CostOverviewView.vue'),
    meta: { title: '费用中心', roles: ALL_ROLES },
  },
  {
    path: '/cost/credits',
    name: 'cost-credits',
    component: () => import('./views/CostCreditsView.vue'),
    meta: { title: 'AWS Credits', roles: ALL_ROLES },
  },
  {
    path: '/cost/budgets',
    name: 'cost-budgets',
    component: () => import('./views/CostBudgetsView.vue'),
    meta: { title: '预算与告警', roles: ALL_ROLES },
  },
  {
    path: '/logs/audit',
    name: 'logs-audit',
    component: () => import('./views/AuditLogsView.vue'),
    meta: { title: '操作审计日志', roles: ALL_ROLES },
  },
  {
    path: '/logs/cloud-api',
    name: 'logs-cloud-api',
    component: () => import('./views/CloudApiLogsView.vue'),
    meta: { title: '云 API 调用日志', roles: ADMIN_ONLY },
  },
  {
    path: '/logs/logins',
    name: 'logs-logins',
    component: () => import('./views/LoginLogsView.vue'),
    meta: { title: '登录与安全事件日志', roles: ALL_ROLES },
  },
  {
    path: '/logs/system',
    name: 'logs-system',
    component: () => import('./views/SystemLogsView.vue'),
    meta: { title: '系统组件日志', roles: ADMIN_ONLY },
  },
  {
    path: '/settings',
    name: 'settings',
    component: () => import('./views/SettingsPreferencesView.vue'),
    meta: { title: '个人资料与偏好', roles: ALL_ROLES },
  },
  {
    path: '/settings/tokens',
    name: 'settings-tokens',
    component: () => import('./views/ApiTokensView.vue'),
    meta: { title: 'API 令牌管理', roles: ALL_ROLES },
  },
  {
    path: '/settings/backups',
    name: 'settings-backups',
    component: () => import('./views/BackupsView.vue'),
    meta: { title: '加密备份与恢复', roles: ADMIN_ONLY },
  },
  {
    path: '/settings/system',
    name: 'settings-system',
    component: () => import('./views/SystemInfoView.vue'),
    meta: { title: '系统信息与健康', roles: ALL_ROLES },
  },
]
