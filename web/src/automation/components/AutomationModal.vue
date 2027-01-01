<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'

const props = withDefaults(
  defineProps<{
    open: boolean
    title: string
    maxWidth?: string
  }>(),
  {
    maxWidth: '640px',
  },
)

const emit = defineEmits<{
  close: []
}>()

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

function onKeydown(evt: KeyboardEvent) {
  if (!props.open) return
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
  async (opened) => {
    if (opened) {
      previousFocus.value = document.activeElement as HTMLElement | null
      window.addEventListener('keydown', onKeydown)
      await nextTick()
      if (dialogRef.value) {
        const focusables = getFocusableElements(dialogRef.value)
        ;(focusables[0] ?? dialogRef.value).focus()
      }
    } else {
      window.removeEventListener('keydown', onKeydown)
      previousFocus.value?.focus?.()
      previousFocus.value = null
    }
  },
)

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeydown)
})
</script>

<template>
  <div
    v-if="open"
    class="cp-modal-backdrop"
    role="presentation"
    @click.self="emit('close')"
  >
    <div
      ref="dialogRef"
      class="cp-modal-dialog"
      role="dialog"
      aria-modal="true"
      :aria-label="title"
      tabindex="-1"
      :style="{ maxWidth }"
    >
      <div class="cp-modal-head">
        <h2 class="cp-modal-title">{{ title }}</h2>
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          aria-label="关闭弹窗"
          @click="emit('close')"
        >
          关闭
        </button>
      </div>
      <div class="cp-modal-body">
        <slot />
      </div>
    </div>
  </div>
</template>

<style scoped>
.cp-modal-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--cp-border);
  margin-bottom: 14px;
}

.cp-modal-title {
  margin: 0;
  font-size: 17px;
}

.cp-modal-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
</style>
