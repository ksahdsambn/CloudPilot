import type { RouteRecordRaw } from 'vue-router'
import { ALL_ROLES } from './nav'

export const shellRoutes: RouteRecordRaw[] = [
  {
    path: '/',
    redirect: '/overview',
  },
  {
    path: '/403',
    name: 'forbidden',
    component: () => import('./ForbiddenView.vue'),
    meta: { title: '无权访问', roles: ALL_ROLES },
  },
  {
    path: '/:pathMatch(.*)*',
    name: 'not-found',
    component: () => import('./NotFoundView.vue'),
    meta: { title: '页面不存在', public: true },
  },
]
