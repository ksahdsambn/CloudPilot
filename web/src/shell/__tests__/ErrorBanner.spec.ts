import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import ErrorBanner from '../ErrorBanner.vue'
import { ApiError } from '@/api/client'

describe('ErrorBanner', () => {
  it('renders request_id, retryAfterSeconds, and triggers retry & dismiss', async () => {
    const error = new ApiError({
      status: 429,
      code: 'RATE_LIMITED',
      message: '请求过于频繁，请稍后再试',
      requestId: 'req_rate_001',
      retryable: true,
      retryAfterSeconds: 12,
    })

    const wrapper = mount(ErrorBanner, {
      props: {
        error,
      },
    })

    const banner = wrapper.get('[data-testid="global-error-banner"]')
    expect(banner.attributes('role')).toBe('alert')
    expect(banner.attributes('aria-live')).toBe('assertive')
    expect(banner.text()).toContain('RATE_LIMITED')
    expect(banner.text()).toContain('请求过于频繁')
    expect(wrapper.get('[data-testid="error-request-id"]').text()).toContain('req_rate_001')
    expect(wrapper.get('[data-testid="error-retry-after"]').text()).toContain('12 秒后重试')

    await wrapper.get('[data-testid="error-retry-btn"]').trigger('click')
    expect(wrapper.emitted('retry')).toHaveLength(1)

    await wrapper.get('[data-testid="error-dismiss-btn"]').trigger('click')
    expect(wrapper.emitted('dismiss')).toHaveLength(1)
  })

  it('hides retry button when error is non-retryable and allowRetry is false', () => {
    const error = new ApiError({
      status: 409,
      code: 'PROTECTION_LOCKED',
      message: '实例已开启销毁保护',
      requestId: 'req_lock_002',
      retryable: false,
    })

    const wrapper = mount(ErrorBanner, {
      props: {
        error,
        allowRetry: false,
      },
    })

    expect(wrapper.find('[data-testid="error-retry-btn"]').exists()).toBe(false)
    expect(wrapper.get('[data-testid="error-request-id"]').text()).toContain('req_lock_002')
  })
})
