<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'
import CpIcon from '@/components/CpIcon.vue'

const props = withDefaults(
  defineProps<{
    open: boolean
    title: string
    maxWidth?: string
  }>(),
  {
    maxWidth: '560px',
  },
)

const emit = defineEmits<{
  close: []
}>()

const backdropRef = ref<HTMLElement | null>(null)
const dialogRef = ref<HTMLElement | null>(null)
const previousFocus = ref<HTMLElement | null>(null)

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  const selector = [
    'a[href]',
    'button:not([disabled])',
    'input:not([disabled])',
    'select:not([disabled])',
    'textarea:not([disabled])',
    '[tabindex]:not([tabindex="-1"])',
  ].join(',')
  return Array.from(container.querySelectorAll<HTMLElement>(selector))
}

function isTopmostModal(): boolean {
  if (typeof document === 'undefined' || !backdropRef.value) return true
  const backdrops = Array.from(document.querySelectorAll<HTMLElement>('.cp-modal-backdrop'))
  if (backdrops.length <= 1) return true
  let topEl: HTMLElement | null = null
  let topZ = -Infinity
  for (const el of backdrops) {
    const rawZ = typeof window !== 'undefined' ? Number.parseInt(window.getComputedStyle(el).zIndex || '0', 10) : 0
    const z = Number.isFinite(rawZ) ? rawZ : 0
    if (z >= topZ) {
      topZ = z
      topEl = el
    }
  }
  return topEl === backdropRef.value
}

function onKeydown(evt: KeyboardEvent) {
  if (!props.open || !isTopmostModal()) return
  if (evt.key === 'Escape') {
    evt.preventDefault()
    emit('close')
    return
  }
  if (evt.key === 'Tab' && dialogRef.value) {
    const focusables = getFocusableElements(dialogRef.value)
    if (focusables.length === 0) return
    const first = focusables[0]!
    const last = focusables[focusables.length - 1]!
    const active = document.activeElement as HTMLElement | null
    if (evt.shiftKey) {
      if (active === first || !dialogRef.value.contains(active)) {
        evt.preventDefault()
        last.focus()
      }
    } else if (active === last || !dialogRef.value.contains(active)) {
      evt.preventDefault()
      first.focus()
    }
  }
}

watch(
  () => props.open,
  async (opened, wasOpened) => {
    if (opened) {
      previousFocus.value =
        typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null
      if (typeof window !== 'undefined') {
        window.addEventListener('keydown', onKeydown)
      }
      await nextTick()
      if (dialogRef.value) {
        const focusables = getFocusableElements(dialogRef.value)
        ;(focusables[0] ?? dialogRef.value).focus()
      }
    } else {
      if (typeof window !== 'undefined') {
        window.removeEventListener('keydown', onKeydown)
      }
      if (wasOpened) {
        previousFocus.value?.focus?.()
        previousFocus.value = null
      }
    }
  },
  { immediate: true },
)

onBeforeUnmount(() => {
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', onKeydown)
  }
})
</script>

<template>
  <div
    v-if="open"
    ref="backdropRef"
    class="cp-modal-backdrop cp-domain-backdrop"
    role="presentation"
    @click.self="emit('close')"
  >
    <div
      ref="dialogRef"
      class="cp-modal-dialog cp-domain-dialog"
      role="dialog"
      aria-modal="true"
      :aria-label="title"
      tabindex="-1"
      :style="{ maxWidth }"
    >
      <header class="cp-modal-head">
        <h2 class="cp-modal-title">{{ title }}</h2>
        <button
          type="button"
          class="cp-modal-close-btn"
          aria-label="关闭弹窗"
          @click="emit('close')"
        >
          <CpIcon name="close" :size="18" />
        </button>
      </header>
      <div class="cp-modal-body">
        <slot />
      </div>
      <footer v-if="$slots.footer" class="cp-modal-footer">
        <slot name="footer" />
      </footer>
    </div>
  </div>
</template>

<style scoped>
.cp-domain-backdrop {
  position: fixed;
  inset: 0;
  z-index: 1000;
  background: var(--cp-backdrop, rgba(12, 31, 44, 0.36));
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
}

.cp-domain-dialog {
  width: 100%;
  max-height: min(88dvh, calc(100dvh - 32px));
  background: var(--cp-surface, #FFFFFF);
  border: 1px solid var(--cp-border, #E3EAF0);
  border-radius: var(--cp-radius-modal, 20px);
  box-shadow: var(--cp-shadow-lg, 0 20px 56px rgba(15, 36, 56, 0.18));
  padding: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.cp-modal-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 18px 24px;
  border-bottom: 1px solid var(--cp-border, #E3EAF0);
  flex-shrink: 0;
}

.cp-modal-title {
  margin: 0;
  font-size: 18px;
  line-height: 26px;
  font-weight: 700;
  color: var(--cp-text, #080B0D);
}

.cp-modal-close-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--cp-text-muted, #526176);
  cursor: pointer;
  flex-shrink: 0;
}

.cp-modal-close-btn:hover {
  background: var(--cp-surface-muted, #F4F6F9);
  color: var(--cp-text, #080B0D);
}

.cp-modal-body {
  padding: 24px;
  overflow-y: auto;
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding-bottom: max(24px, env(safe-area-inset-bottom, 0px));
}

.cp-modal-footer {
  padding: 16px 24px calc(16px + env(safe-area-inset-bottom, 0px));
  border-top: 1px solid var(--cp-border, #E3EAF0);
  background: var(--cp-surface, #FFFFFF);
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 10px;
  flex-shrink: 0;
}

@media (max-width: 1023px) {
  .cp-modal-close-btn {
    min-width: 40px;
    min-height: 40px;
  }
}

@media (max-width: 767px) {
  .cp-modal-head {
    padding: 16px 18px;
  }

  .cp-modal-body {
    padding: 18px;
    padding-bottom: max(20px, env(safe-area-inset-bottom, 0px));
  }

  .cp-modal-footer {
    padding: 14px 18px max(18px, env(safe-area-inset-bottom, 0px));
  }

  .cp-modal-close-btn {
    min-width: 44px;
    min-height: 44px;
  }
}
</style>
