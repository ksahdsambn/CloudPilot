import type { InjectionKey } from 'vue'

export interface PageHeaderRegistry {
  register: () => void
  unregister: () => void
}

export const PAGE_HEADER_REGISTRY_KEY: InjectionKey<PageHeaderRegistry> =
  Symbol('CloudPilotPageHeaderRegistry')
