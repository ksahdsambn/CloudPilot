<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'

const props = withDefaults(
  defineProps<{
    open: boolean
    title: string
    wide?: boolean
  }>(),
  {
    wide: false,
  },
)

const emit = defineEmits<{
  close: []
}>()

const dialogRef = ref<HTMLElement | null>(null)
const previousFocus = ref<HTMLElement | null>(null)

function getFocusableElements(): HTMLElement[] {
  if (!dialogRef.value) return []
  return Array.from(
    dialogRef.value.querySelectorAll<HTMLElement>(
      'button:not(:disabled), a[href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])',
    ),
  )
}

function handleKeydown(event: KeyboardEvent) {
  if (!props.open) return
  if (event.key === 'Escape') {
    event.preventDefault()
    emit('close')
    return
  }
  if (event.key === 'Tab') {
    const list = getFocusableElements()
    if (list.length === 0) return
    const first = list[0]
    const last = list[list.length - 1]
    if (!first || !last) return
    const active = document.activeElement as HTMLElement | null
    if (event.shiftKey) {
      if (active === first || !dialogRef.value?.contains(active)) {
        event.preventDefault()
        last.focus()
      }
    } else if (active === last || !dialogRef.value?.contains(active)) {
      event.preventDefault()
      first.focus()
    }
  }
}

watch(
  () => props.open,
  async (isOpen) => {
    if (isOpen) {
      previousFocus.value =
        typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null
      if (typeof document !== 'undefined') {
        document.addEventListener('keydown', handleKeydown)
      }
      await nextTick()
      const first = getFocusableElements()[0]
      first?.focus()
    } else {
      if (typeof document !== 'undefined') {
        document.removeEventListener('keydown', handleKeydown)
      }
      previousFocus.value?.focus()
      previousFocus.value = null
    }
  },
)

onBeforeUnmount(() => {
  if (typeof document !== 'undefined') {
    document.removeEventListener('keydown', handleKeydown)
  }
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
      :style="wide ? 'max-width: 780px' : undefined"
      role="dialog"
      aria-modal="true"
      :aria-label="title"
    >
      <header class="cp-modal-header">
        <h2 class="cp-modal-title">{{ title }}</h2>
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          aria-label="关闭弹窗"
          @click="emit('close')"
        >
          ✕
        </button>
      </header>
      <div class="cp-modal-body">
        <slot />
      </div>
    </div>
  </div>
</template>

<style scoped>
.cp-modal-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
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
