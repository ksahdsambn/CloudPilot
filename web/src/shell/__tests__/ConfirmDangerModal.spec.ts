import { afterEach, describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import { defineComponent, nextTick, ref } from 'vue'
import ConfirmDangerModal from '../ConfirmDangerModal.vue'
import ReauthPromptModal from '../ReauthPromptModal.vue'
import { resetAuthStoreForTest, setAuthenticatedUser } from '../authStore'

describe('ConfirmDangerModal', () => {
  afterEach(() => {
    resetAuthStoreForTest()
    document.body.innerHTML = ''
  })

  it('visually and verbally distinguishes remove_monitoring from destroy', async () => {
    const removeWrapper = mount(ConfirmDangerModal, {
      attachTo: document.body,
      props: {
        open: true,
        mode: 'remove_monitoring',
        resourceName: 'web-prod-01',
        resourceArn: 'arn:aws:lightsail:ap-southeast-1:123456:Instance/web-prod-01',
        generation: 4,
      },
    })

    const modalEl = removeWrapper.get('[data-testid="confirm-danger-modal"]')
    expect(modalEl.classes()).toContain('cp-modal-caution')
    expect(modalEl.classes()).not.toContain('cp-modal-danger')
    expect(removeWrapper.get('[data-testid="confirm-mode-badge"]').classes()).toContain('cp-badge-warning')
    expect(removeWrapper.get('[data-testid="remove-monitoring-notice"]').text()).toContain(
      'AWS 实例仍将继续运行并产生云端费用',
    )

    const confirmRemoveBtn = removeWrapper.get('[data-testid="confirm-remove-monitoring-btn"]')
    expect(confirmRemoveBtn.classes()).toContain('cp-btn-warning')
    expect(confirmRemoveBtn.classes()).not.toContain('cp-btn-danger')
    expect(removeWrapper.find('[data-testid="confirm-danger-btn"]').exists()).toBe(false)

    await confirmRemoveBtn.trigger('click')
    expect(removeWrapper.emitted('confirm')?.[0]?.[0]).toMatchObject({
      mode: 'remove_monitoring',
      dnsPolicy: 'keep',
    })
    removeWrapper.unmount()

    const destroyWrapper = mount(ConfirmDangerModal, {
      attachTo: document.body,
      props: {
        open: true,
        mode: 'destroy',
        resourceName: 'web-prod-01',
        resourceArn: 'arn:aws:lightsail:ap-southeast-1:123456:Instance/web-prod-01',
        generation: 4,
        impactSummary: '将永久销毁云主机及其系统盘快照以外的数据。',
        billingNotice: '停止按小时计费，未释放的静态 IP 可能继续按未挂载计费。',
        protectionLocked: false,
        allowDestroy: true,
        reauthenticated: true,
      },
    })

    await nextTick()
    const destroyModal = destroyWrapper.get('[data-testid="confirm-danger-modal"]')
    expect(destroyModal.classes()).toContain('cp-modal-danger')
    expect(destroyWrapper.get('[data-testid="confirm-mode-badge"]').classes()).toContain('cp-badge-danger')
    expect(destroyWrapper.get('[data-testid="danger-destroy-notice"]').text()).toContain('计费说明')
    expect(destroyWrapper.text()).toContain('代次（generation）')
    expect(destroyWrapper.text()).toContain('4')
    expect(document.activeElement).toBe(destroyWrapper.get('[data-testid="confirm-cancel-btn"]').element)

    const destroyBtn = destroyWrapper.get('[data-testid="confirm-danger-btn"]')
    expect(destroyBtn.classes()).toContain('cp-btn-danger')
    expect((destroyBtn.element as HTMLButtonElement).disabled).toBe(true)

    await destroyWrapper.get('[data-testid="confirm-phrase-input"]').setValue('web-prod-01')
    expect((destroyBtn.element as HTMLButtonElement).disabled).toBe(false)

    await destroyBtn.trigger('click')
    expect(destroyWrapper.emitted('confirm')?.[0]?.[0]).toMatchObject({
      mode: 'destroy',
      cleanupManagedDns: true,
    })
    destroyWrapper.unmount()
  })

  it('blocks destroy when protectionLocked or reauth is missing and closes on Escape', async () => {
    const wrapper = mount(ConfirmDangerModal, {
      attachTo: document.body,
      props: {
        open: true,
        mode: 'destroy',
        resourceName: 'db-node-01',
        protectionLocked: true,
        allowDestroy: true,
        reauthenticated: false,
      },
    })

    expect(wrapper.get('[data-testid="destroy-blocked-alert"]').text()).toContain('销毁保护锁')
    expect(wrapper.find('[data-testid="reauth-required-notice"]').exists()).toBe(true)
    expect((wrapper.get('[data-testid="confirm-danger-btn"]').element as HTMLButtonElement).disabled).toBe(
      true,
    )

    await wrapper.get('[data-testid="trigger-reauth-btn"]').trigger('click')
    expect(wrapper.emitted('request-reauth')).toHaveLength(1)

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    await nextTick()
    expect(wrapper.emitted('close')).toHaveLength(1)
    wrapper.unmount()
  })

  it('isolates Escape and Tab to topmost ReauthPromptModal when stacked above ConfirmDangerModal', async () => {
    setAuthenticatedUser({
      id: 'u_admin',
      username: 'admin',
      email: 'admin@example.com',
      display_name: '超管',
      role: 'super_admin',
      disabled: false,
      totp_enabled: false,
      passkey_count: 0,
      timezone: 'Asia/Shanghai',
      created_at: '2026-12-31T00:00:00Z',
    })

    const Host = defineComponent({
      components: { ConfirmDangerModal, ReauthPromptModal },
      setup() {
        const dangerOpen = ref(true)
        const reauthOpen = ref(false)
        return { dangerOpen, reauthOpen }
      },
      template: `
        <div>
          <ConfirmDangerModal
            :open="dangerOpen"
            mode="destroy"
            resource-name="web-prod-01"
            :reauthenticated="false"
            @close="dangerOpen = false"
            @request-reauth="reauthOpen = true"
          />
          <ReauthPromptModal
            :open="reauthOpen"
            action-label="销毁实例"
            @close="reauthOpen = false"
          />
        </div>
      `,
    })

    const wrapper = mount(Host, { attachTo: document.body })
    await nextTick()

    const reauthTrigger = wrapper.get('[data-testid="trigger-reauth-btn"]')
    ;(reauthTrigger.element as HTMLElement).focus()
    await reauthTrigger.trigger('click')
    await nextTick()
    await nextTick()

    const reauthDialog = wrapper.get('[data-testid="reauth-prompt-modal"]').element
    expect(reauthDialog.contains(document.activeElement)).toBe(true)

    // Tabbing wraps inside ReauthPromptModal, never escaping to ConfirmDangerModal below
    for (let i = 0; i < 8; i += 1) {
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', cancelable: true }))
      await nextTick()
      expect(reauthDialog.contains(document.activeElement)).toBe(true)
    }

    // Escape closes ONLY ReauthPromptModal and keeps ConfirmDangerModal open
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', cancelable: true }))
    await nextTick()
    await nextTick()

    expect(wrapper.find('[data-testid="reauth-prompt-modal"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="confirm-danger-modal"]').exists()).toBe(true)
    expect(wrapper.get('[data-testid="confirm-danger-modal"]').element.contains(document.activeElement)).toBe(true)

    wrapper.unmount()
  })
})
