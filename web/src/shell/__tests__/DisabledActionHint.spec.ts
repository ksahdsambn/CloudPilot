import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import DisabledActionHint from '../DisabledActionHint.vue'
import { routes } from '@/router'

async function makeRouter() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes,
  })
  await router.push('/instances')
  await router.isReady()
  return router
}

describe('DisabledActionHint', () => {
  it('renders explicit disabled reason, aria-describedby binding, and action link', async () => {
    const router = await makeRouter()
    const wrapper = mount(DisabledActionHint, {
      global: { plugins: [router] },
      props: {
        id: 'destroy-btn',
        disabled: true,
        reason: '实例已开启销毁保护，请先解除保护锁',
        actionLabel: '前往解除保护',
        actionTo: '/automation/locks',
      },
      slots: {
        default: ({ describedBy, title }: { describedBy?: string; title?: string }) =>
          `<button id="destroy-btn" disabled aria-describedby="${describedBy ?? ''}" title="${title ?? ''}">销毁</button>`,
      },
    })

    const reasonEl = wrapper.get('[data-testid="disabled-action-reason"]')
    expect(reasonEl.attributes('id')).toBe('destroy-btn-reason')
    expect(reasonEl.text()).toContain('实例已开启销毁保护')
    const link = wrapper.get('[data-testid="disabled-action-link"]')
    expect(link.text()).toBe('前往解除保护')
    expect(link.attributes('href')).toBe('/automation/locks')
  })

  it('supports standard reasonCode preset and hides reason when enabled', async () => {
    const router = await makeRouter()
    const wrapper = mount(DisabledActionHint, {
      global: { plugins: [router] },
      props: {
        id: 'start-btn',
        disabled: true,
        reasonCode: 'TRAFFIC_BREAKER_LOCKED',
      },
      slots: {
        default: '<button disabled>开机</button>',
      },
    })

    expect(wrapper.get('[data-testid="disabled-action-reason"]').text()).toContain('流量熔断锁')
    expect(wrapper.get('[data-testid="disabled-action-link"]').text()).toBe('查看熔断锁')

    await wrapper.setProps({ disabled: false })
    expect(wrapper.find('[data-testid="disabled-action-reason"]').exists()).toBe(false)
  })
})
