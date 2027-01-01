import type { RouteRecordRaw } from 'vue-router'
import { ADMIN_ONLY, ALL_ROLES } from '@/shell/nav'

export const accessRoutes: RouteRecordRaw[] = [
  {
    path: '/bootstrap',
    name: 'bootstrap',
    component: () => import('./views/BootstrapView.vue'),
    meta: { title: '首次初始化引导', public: true, layout: 'public' },
  },
  {
    path: '/login',
    name: 'login',
    component: () => import('./views/LoginView.vue'),
    meta: { title: '登录', public: true, layout: 'public' },
  },
  {
    path: '/invite/accept',
    name: 'invite-accept',
    component: () => import('./views/InviteAcceptView.vue'),
    meta: { title: '接受邀请注册', public: true, layout: 'public' },
  },
  {
    path: '/password-reset',
    name: 'password-reset',
    component: () => import('./views/PasswordResetView.vue'),
    meta: { title: '重置密码', public: true, layout: 'public' },
  },
  {
    path: '/accounts',
    name: 'accounts',
    component: () => import('./views/AccountsView.vue'),
    meta: { title: '云账号', roles: ALL_ROLES },
  },
  {
    path: '/accounts/unassigned',
    name: 'accounts-unassigned',
    component: () => import('./views/UnassignedResourcesView.vue'),
    meta: { title: '未分配资源认领', roles: ADMIN_ONLY },
  },
  {
    path: '/accounts/:id',
    name: 'account-detail',
    component: () => import('./views/AccountDetailView.vue'),
    meta: { title: '云账号详情', roles: ALL_ROLES },
  },
  {
    path: '/users',
    name: 'users',
    component: () => import('./views/UsersView.vue'),
    meta: { title: '用户管理', roles: ADMIN_ONLY },
  },
  {
    path: '/users/invitations',
    name: 'user-invitations',
    component: () => import('./views/InvitationsView.vue'),
    meta: { title: '邀请管理', roles: ADMIN_ONLY },
  },
  {
    path: '/users/transfers',
    name: 'user-transfers',
    component: () => import('./views/OwnershipTransfersView.vue'),
    meta: { title: '所有权转移', roles: ADMIN_ONLY },
  },
  {
    path: '/users/:id',
    name: 'user-detail',
    component: () => import('./views/UserDetailView.vue'),
    meta: { title: '用户配额配置', roles: ADMIN_ONLY },
  },
  {
    path: '/settings/security',
    name: 'settings-security',
    component: () => import('./views/SecuritySettingsView.vue'),
    meta: { title: '多因素认证与登录设备', roles: ALL_ROLES },
  },
  {
    path: '/settings/quotas',
    name: 'settings-quotas',
    component: () => import('./views/QuotasView.vue'),
    meta: { title: '我的资源配额与用量', roles: ALL_ROLES },
  },
]
