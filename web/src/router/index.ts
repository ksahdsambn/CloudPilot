import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import { accessRoutes } from '@/access/routes'
import { automationRoutes } from '@/automation/routes'
import { computeRoutes } from '@/compute/routes'
import { consoleRoutes } from '@/console/routes'
import { integrationsRoutes } from '@/integrations/routes'
import { ensureAuthGuard } from '@/shell/authStore'
import { shellRoutes } from '@/shell/routes'
import { trafficRoutes } from '@/traffic/routes'

export const routes: RouteRecordRaw[] = [
  ...accessRoutes,
  ...computeRoutes,
  ...trafficRoutes,
  ...automationRoutes,
  ...integrationsRoutes,
  ...consoleRoutes,
  ...shellRoutes,
]

export function createAppRouter() {
  const router = createRouter({
    history: createWebHistory(),
    routes,
  })

  router.beforeEach(async (to) => {
    const title = to.meta.title as string | undefined
    if (typeof document !== 'undefined') {
      document.title = title ? `${title} - CloudPilot 控制台` : 'CloudPilot 控制台'
    }
    return ensureAuthGuard(to)
  })

  return router
}

export const router = createAppRouter()
export default router
