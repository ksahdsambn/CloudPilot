import type { RouteRecordRaw } from 'vue-router'
import { ALL_ROLES, WRITE_ROLES } from '@/shell/nav'

export const computeRoutes: RouteRecordRaw[] = [
  {
    path: '/instances',
    name: 'instances',
    component: () => import('./views/InstancesView.vue'),
    meta: { title: '服务器列表', roles: ALL_ROLES },
  },
  {
    path: '/instances/create',
    name: 'instance-create',
    component: () => import('./views/InstanceCreateView.vue'),
    meta: { title: '创建服务器', roles: WRITE_ROLES },
  },
  {
    path: '/instances/:id',
    name: 'instance-detail',
    component: () => import('./views/InstanceDetailView.vue'),
    meta: { title: '服务器详情', roles: ALL_ROLES },
  },
  {
    path: '/templates',
    name: 'templates',
    component: () => import('./views/TemplatesView.vue'),
    meta: { title: '启动模板库', roles: ALL_ROLES },
  },
  {
    path: '/ssh-keys',
    name: 'ssh-keys',
    component: () => import('./views/SshKeysView.vue'),
    meta: { title: 'SSH 密钥管理', roles: ALL_ROLES },
  },
  {
    path: '/firewalls',
    name: 'firewalls',
    component: () => import('./views/FirewallsView.vue'),
    meta: { title: '防火墙模板库', roles: ALL_ROLES },
  },
  {
    path: '/snapshots',
    name: 'snapshots',
    component: () => import('./views/SnapshotsView.vue'),
    meta: { title: '快照与定时策略', roles: ALL_ROLES },
  },
  {
    path: '/static-ips',
    name: 'static-ips',
    component: () => import('./views/StaticIpsView.vue'),
    meta: { title: '静态 IPv4 管理', roles: ALL_ROLES },
  },
  {
    path: '/disks',
    name: 'disks',
    component: () => import('./views/DisksView.vue'),
    meta: { title: '关联磁盘管理', roles: ALL_ROLES },
  },
]
