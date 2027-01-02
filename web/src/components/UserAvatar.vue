<script setup lang="ts">
import { computed, ref, watch } from 'vue'

const props = withDefaults(
  defineProps<{
    name?: string | null
    src?: string | null
    size?: number
  }>(),
  {
    name: '',
    src: null,
    size: 48,
  },
)

const imageFailed = ref(false)

watch(
  () => props.src,
  () => {
    imageFailed.value = false
  },
)

const showImage = computed(() => Boolean(props.src) && !imageFailed.value)

const initial = computed(() => {
  const trimmed = (props.name ?? '').trim()
  if (!trimmed) return 'U'
  return trimmed.slice(0, 1).toUpperCase()
})

const fontSize = computed(() => Math.max(12, Math.round(props.size * 0.4)))
</script>

<template>
  <span
    class="cp-user-avatar"
    :style="{
      width: `${size}px`,
      height: `${size}px`,
      fontSize: `${fontSize}px`,
    }"
    aria-hidden="true"
  >
    <img
      v-if="showImage"
      :src="src || undefined"
      alt=""
      class="cp-user-avatar-img"
      @error="imageFailed = true"
    />
    <span v-else class="cp-user-avatar-initial">{{ initial }}</span>
  </span>
</template>

<style scoped>
.cp-user-avatar {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 50%;
  overflow: hidden;
  flex-shrink: 0;
  background: linear-gradient(135deg, #d5fbef 0%, #c8e6dc 100%);
  border: 1px solid rgba(0, 87, 71, 0.16);
  color: var(--cp-primary, #005747);
  font-weight: 700;
  user-select: none;
}

.cp-user-avatar-img {
  width: 100%;
  height: 100%;
  object-fit: cover;
  display: block;
}

.cp-user-avatar-initial {
  line-height: 1;
}
</style>
