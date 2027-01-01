import type { RouteRecordRaw } from 'vue-router'
import { ALL_ROLES, WRITE_ROLES } from '@/shell/nav'

export const integrationsRoutes: RouteRecordRaw[] = [
  {
    path: '/dns/providers',
    name: 'dns-providers',
    component: () => import('./views/DnsProvidersView.vue'),
    meta: { title: 'DNS 服务商', roles: WRITE_ROLES },
  },
  {
    path: '/dns/zones',
    name: 'dns-zones',
    component: () => import('./views/DnsZonesView.vue'),
    meta: { title: '授权域名', roles: ALL_ROLES },
  },
  {
    path: '/dns/bindings',
    name: 'dns-bindings',
    component: () => import('./views/DnsBindingsView.vue'),
    meta: { title: 'DDNS 绑定列表', roles: ALL_ROLES },
  },
  {
    path: '/dns/bindings/:id',
    name: 'dns-binding-detail',
    component: () => import('./views/DnsBindingDetailView.vue'),
    meta: { title: 'DNS 同步详情', roles: ALL_ROLES },
  },
  {
    path: '/notifications/channels',
    name: 'notifications-channels',
    component: () => import('./views/NotificationChannelsView.vue'),
    meta: { title: '通知渠道', roles: ALL_ROLES },
  },
  {
    path: '/notifications/rules',
    name: 'notifications-rules',
    component: () => import('./views/NotificationRulesView.vue'),
    meta: { title: '事件订阅与免打扰', roles: ALL_ROLES },
  },
  {
    path: '/notifications/digest',
    name: 'notifications-digest',
    component: () => import('./views/NotificationDigestView.vue'),
    meta: { title: '每日摘要配置', roles: ALL_ROLES },
  },
  {
    path: '/notifications/history',
    name: 'notifications-history',
    component: () => import('./views/NotificationHistoryView.vue'),
    meta: { title: '投递历史与重发', roles: ALL_ROLES },
  },
]
