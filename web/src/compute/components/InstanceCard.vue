<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import type { ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import OsIcon from '@/components/OsIcon.vue'
import {
  getInstanceAddressInfo,
  getInstanceDisplayName,
  getInstanceRegionLabel,
  getInstanceStateMeta,
  getPrimaryLockBadge,
  getTrafficProgress,
  resolveInstanceSpecs,
} from './instanceCard'

const props = withDefaults(
  defineProps<{
    instance: ApiSchemas['InstanceSummary']
    bundle?: ApiSchemas['BundleCatalogItem'] | null
    selected?: boolean
    disabled?: boolean
    canManage?: boolean
    menuOpen?: boolean
  }>(),
  {
    bundle: null,
    selected: false,
    disabled: false,
    canManage: true,
    menuOpen: false,
  },
)

const emit = defineEmits<{
  'toggle-select': [id: string]
  'open-detail': [id: string]
  'open-menu': [id: string, anchor?: HTMLElement | null]
  action: [payload: { id: string; action: string }]
  'copy-ip': [payload: { id: string; ip: string }]
}>()

const activeAddressIdx = ref(0)
const copied = ref(false)
const copyFailed = ref(false)
const ipTextRef = ref<HTMLElement | null>(null)
let copyTimer: ReturnType<typeof setTimeout> | null = null
let copyFailTimer: ReturnType<typeof setTimeout> | null = null

const displayName = computed(() => getInstanceDisplayName(props.instance))
const regionLabel = computed(() => getInstanceRegionLabel(props.instance.region))
const addressInfo = computed(() => getInstanceAddressInfo(props.instance))
const stateMeta = computed(() => getInstanceStateMeta(props.instance.state))
const lockBadge = computed(() => getPrimaryLockBadge(props.instance.active_lock_types))
const hasDeletionCountdown = computed(() =>
  props.instance.active_lock_types.includes('deletion_countdown'),
)
const specs = computed(() => resolveInstanceSpecs(props.instance, props.bundle))
const traffic = computed(() => getTrafficProgress(props.instance))

const currentAddress = computed(() => {
  const list = addressInfo.value.allAddresses
  if (list.length === 0) return null
  const idx = activeAddressIdx.value % list.length
  return list[idx] ?? list[0] ?? null
})

const currentAddressDisplay = computed(() => {
  const entry = currentAddress.value
  if (!entry) return '暂无地址'
  if (entry.kind === 'public_ipv4') return entry.value
  return `${entry.tag} ${entry.value}`
})

function cycleAddress() {
  const count = addressInfo.value.allAddresses.length
  if (count <= 1) return
  activeAddressIdx.value = (activeAddressIdx.value + 1) % count
}

function selectIpForManualCopy() {
  if (typeof window === 'undefined' || typeof document === 'undefined' || !ipTextRef.value) {
    return
  }
  try {
    const range = document.createRange()
    range.selectNodeContents(ipTextRef.value)
    const selection = window.getSelection()
    if (selection) {
      selection.removeAllRanges()
      selection.addRange(range)
    }
  } catch {
    // Ignore selection errors in restricted environments
  }
}

function showCopyFailureFallback() {
  copied.value = false
  copyFailed.value = true
  selectIpForManualCopy()
  if (copyFailTimer) clearTimeout(copyFailTimer)
  copyFailTimer = setTimeout(() => {
    copyFailed.value = false
    copyFailTimer = null
  }, 4000)
}

async function handleCopyIp() {
  const ip = currentAddress.value?.value
  if (!ip) return
  if (typeof navigator === 'undefined' || typeof navigator.clipboard?.writeText !== 'function') {
    showCopyFailureFallback()
    return
  }
  try {
    await navigator.clipboard.writeText(ip)
    copyFailed.value = false
    copied.value = true
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      copied.value = false
      copyTimer = null
    }, 1500)
    emit('copy-ip', { id: props.instance.id, ip })
  } catch {
    showCopyFailureFallback()
  }
}

function handleMoreClick(ev: MouseEvent) {
  emit('open-menu', props.instance.id, ev.currentTarget as HTMLElement | null)
}

function handleManageClick(ev: MouseEvent) {
  emit('open-menu', props.instance.id, ev.currentTarget as HTMLElement | null)
  emit('action', { id: props.instance.id, action: 'manage' })
}

onBeforeUnmount(() => {
  if (copyTimer) {
    clearTimeout(copyTimer)
    copyTimer = null
  }
  if (copyFailTimer) {
    clearTimeout(copyFailTimer)
    copyFailTimer = null
  }
})
</script>

<template>
  <article
    class="cp-inst-card"
    :class="{ 'is-selected': selected, 'is-disabled': disabled, 'is-menu-open': menuOpen }"
    data-testid="instance-card"
    :data-instance-id="instance.id"
  >
    <!-- Row 1: Identity, state, lock & overflow -->
    <div class="cp-inst-card-head">
      <div class="cp-inst-card-identity">
        <OsIcon
          :platform="instance.platform"
          :blueprint-id="instance.blueprint_id"
          :size="36"
        />
        <RouterLink
          :to="`/instances/${instance.id}`"
          class="cp-inst-card-name"
          :title="displayName"
          @click="emit('open-detail', instance.id)"
        >
          {{ displayName }}
        </RouterLink>
      </div>

      <div class="cp-inst-card-badges">
        <span class="cp-state-pill" :class="`is-${stateMeta.tone}`">
          <span
            class="cp-state-dot"
            :style="{ backgroundColor: stateMeta.dotColor }"
            aria-hidden="true"
          />
          <span>{{ stateMeta.label }}</span>
        </span>

        <span
          v-if="lockBadge"
          class="cp-lock-chip"
          :class="`is-${lockBadge.tone}`"
          :title="lockBadge.label"
          :aria-label="
            lockBadge.extraLockCount > 0
              ? `${lockBadge.label}，另有 ${lockBadge.extraLockCount} 个锁`
              : lockBadge.label
          "
        >
          <CpIcon :name="lockBadge.icon" :size="14" />
          <span v-if="lockBadge.extraLockCount > 0" class="cp-lock-extra">
            +{{ lockBadge.extraLockCount }}
          </span>
        </span>

        <button
          type="button"
          class="cp-icon-btn"
          data-testid="instance-card-more-btn"
          :aria-label="`更多操作：${displayName}`"
          @click.stop="handleMoreClick"
        >
          <CpIcon name="ellipsis" :size="18" />
        </button>
      </div>
    </div>

    <!-- Row 2: Region & IP -->
    <div class="cp-inst-card-addr-row">
      <span class="cp-inst-card-addr cp-num">
        <span>{{ regionLabel }}</span>
        <span class="cp-meta-sep" aria-hidden="true">·</span>
        <span ref="ipTextRef" class="cp-inst-card-ip" :title="currentAddressDisplay">{{ currentAddressDisplay }}</span>
      </span>

      <button
        v-if="currentAddress"
        type="button"
        class="cp-copy-btn"
        :class="{ 'is-copied': copied }"
        data-testid="instance-copy-ip-btn"
        :aria-label="copied ? `已复制 ${currentAddress.value}` : `复制 IP ${currentAddress.value}`"
        :title="copied ? '已复制' : `复制 ${currentAddress.value}`"
        @click.stop="handleCopyIp"
      >
        <CpIcon :name="copied ? 'check' : 'copy'" :size="15" />
      </button>

      <button
        v-if="addressInfo.allAddresses.length > 1"
        type="button"
        class="cp-addr-switch-btn"
        :aria-label="`切换查看其他地址（共 ${addressInfo.allAddresses.length} 个）`"
        title="切换显示公网 / 私网 / IPv6 地址"
        @click.stop="cycleAddress"
      >
        +{{ addressInfo.allAddresses.length - 1 }}
      </button>
    </div>

    <div
      v-if="copyFailed && currentAddress"
      class="cp-copy-fallback-hint"
      role="status"
      data-testid="instance-copy-fallback"
    >
      自动复制不可用，请手动选中复制：<code>{{ currentAddress.value }}</code>
    </div>

    <!-- Row 3: Hardware spec strip -->
    <div
      class="cp-inst-spec-strip"
      :title="
        specs.source === 'catalog'
          ? `套餐目录参考规格：${specs.bundleName}`
          : specs.source === 'missing'
            ? `套餐目录暂未匹配 (${specs.bundleName})`
            : undefined
      "
    >
      <div class="cp-inst-spec-col">
        <span class="cp-inst-spec-label">CPU</span>
        <strong class="cp-inst-spec-value cp-num">{{ specs.cpuLabel }}</strong>
      </div>
      <div class="cp-inst-spec-divider" aria-hidden="true" />
      <div class="cp-inst-spec-col">
        <span class="cp-inst-spec-label">内存</span>
        <strong class="cp-inst-spec-value cp-num">{{ specs.ramLabel }}</strong>
      </div>
      <div class="cp-inst-spec-divider" aria-hidden="true" />
      <div class="cp-inst-spec-col">
        <span class="cp-inst-spec-label">磁盘</span>
        <strong class="cp-inst-spec-value cp-num">{{ specs.diskLabel }}</strong>
      </div>
    </div>

    <!-- Row 4: Monthly traffic progress -->
    <div class="cp-inst-card-traffic">
      <div class="cp-inst-card-traffic-row">
        <span class="cp-inst-card-traffic-label">本月流量</span>
        <span class="cp-inst-card-traffic-val cp-num">
          {{ traffic.usedLabel }} / {{ traffic.quotaLabel }}
        </span>
      </div>

      <div
        v-if="traffic.percent !== null"
        class="cp-inst-progress-track"
        role="progressbar"
        :aria-valuenow="traffic.rawPercent ?? 0"
        aria-valuemin="0"
        aria-valuemax="100"
        :aria-label="`${displayName} 本月流量 ${traffic.usedLabel} / ${traffic.quotaLabel}`"
      >
        <div
          class="cp-inst-progress-fill"
          :class="`is-${traffic.barTone}`"
          :style="{ width: `${traffic.percent}%` }"
        />
      </div>
      <div v-else class="cp-inst-progress-note">
        {{ traffic.isUnlimited ? '当前实例不设流量上限' : '暂无有效流量配额' }}
      </div>
    </div>

    <!-- Optional pending destruction alert strip -->
    <div
      v-if="hasDeletionCountdown"
      class="cp-inst-countdown-strip"
      role="status"
    >
      <span class="cp-inst-countdown-text">
        <CpIcon name="clock" :size="14" />
        <span>待销毁倒计时生效中</span>
      </span>
      <button
        type="button"
        class="cp-inst-countdown-link"
        @click.stop="emit('action', { id: instance.id, action: 'inspect-countdown' })"
      >
        查看处理
      </button>
    </div>

    <!-- Footer: Selection checkbox & actions -->
    <footer class="cp-inst-card-footer">
      <label class="cp-inst-select-label" @click.stop>
        <input
          type="checkbox"
          class="cp-inst-checkbox"
          data-testid="instance-select-checkbox"
          :checked="selected"
          :disabled="disabled"
          :aria-label="`选择服务器 ${displayName}`"
          @change="emit('toggle-select', instance.id)"
        />
      </label>

      <div class="cp-inst-card-actions">
        <RouterLink
          :to="`/instances/${instance.id}`"
          class="cp-inst-detail-link"
          data-testid="instance-detail-link"
          @click="emit('open-detail', instance.id)"
        >
          详情
        </RouterLink>

        <button
          type="button"
          class="cp-inst-manage-btn"
          data-testid="instance-manage-btn"
          :disabled="disabled || !canManage"
          :title="!canManage ? '当前角色仅支持只读查看' : undefined"
          @click.stop="handleManageClick"
        >
          <span>管理</span>
          <CpIcon name="chevron-down" :size="14" />
        </button>
      </div>
    </footer>
  </article>
</template>

<style scoped>
.cp-inst-card {
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 20px;
  border-radius: var(--cp-radius, 18px);
  border: 1px solid var(--cp-border, #e3eaf0);
  background: var(--cp-surface, #ffffff);
  box-shadow: 0 3px 8px rgba(22, 48, 69, 0.07), 0 1px 2px rgba(22, 48, 69, 0.04);
  transition:
    transform 160ms cubic-bezier(0.2, 0, 0, 1),
    box-shadow 160ms cubic-bezier(0.2, 0, 0, 1);
}

@media (hover: hover) and (pointer: fine) {
  .cp-inst-card:not(.is-disabled):not(.is-menu-open):not(:has([aria-expanded='true'])):hover {
    transform: translateY(-2px);
    box-shadow: 0 8px 20px rgba(22, 48, 69, 0.1), 0 2px 4px rgba(22, 48, 69, 0.05);
  }
}

.cp-inst-card.is-selected {
  box-shadow:
    inset 0 0 0 2px var(--cp-primary, #005747),
    0 3px 8px rgba(22, 48, 69, 0.07);
}

@media (prefers-reduced-motion: reduce) {
  .cp-inst-card {
    transition: none;
  }
  .cp-inst-card:not(.is-disabled):hover {
    transform: none;
  }
}

.cp-inst-card-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  min-width: 0;
}

.cp-inst-card-identity {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
  flex: 1;
}

.cp-inst-card-name {
  font-size: 22px;
  line-height: 28px;
  font-weight: 700;
  color: var(--cp-text, #080b0d);
  text-decoration: none;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  word-break: break-word;
}

.cp-inst-card-name:hover {
  color: var(--cp-primary, #005747);
}

.cp-inst-card-badges {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}

.cp-state-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 10px;
  border-radius: 10px;
  font-size: 13px;
  font-weight: 600;
  white-space: nowrap;
}

.cp-state-pill.is-success {
  background: #dffbed;
  color: #006538;
}

.cp-state-pill.is-neutral {
  background: #eff2f6;
  color: #374151;
}

.cp-state-pill.is-warning {
  background: #fff5de;
  color: #8b4b00;
}

.cp-state-pill.is-danger {
  background: #fff0f1;
  color: #b4232e;
}

.cp-state-pill.is-primary {
  background: #d5fbef;
  color: #004c3e;
}

.cp-state-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  flex-shrink: 0;
}

.cp-lock-chip {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  height: 28px;
  padding: 0 8px;
  border-radius: 10px;
  font-size: 12px;
  font-weight: 600;
  border: 1px solid transparent;
}

.cp-lock-chip.is-warning {
  background: #fff5de;
  border-color: #ffe2a8;
  color: #8b4b00;
}

.cp-lock-chip.is-danger {
  background: #fff0f1;
  border-color: #f9cbd0;
  color: #b4232e;
}

.cp-lock-chip.is-primary {
  background: #d5fbef;
  border-color: #9be8cf;
  color: #004c3e;
}

.cp-lock-chip.is-neutral {
  background: #eff2f6;
  border-color: #d5dfe9;
  color: #374151;
}

.cp-lock-extra {
  font-variant-numeric: tabular-nums;
}

.cp-icon-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: var(--cp-text-muted, #526176);
  cursor: pointer;
}

.cp-icon-btn:hover {
  background: var(--cp-surface-muted, #f4f6f9);
  color: var(--cp-text, #080b0d);
}

.cp-inst-card-addr-row {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  font-size: 15px;
  line-height: 22px;
  color: var(--cp-text-muted, #526176);
}

.cp-inst-card-addr {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  font-variant-numeric: tabular-nums;
}

.cp-meta-sep {
  opacity: 0.6;
}

.cp-inst-card-ip {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cp-copy-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 26px;
  height: 26px;
  border: 0;
  border-radius: 6px;
  background: transparent;
  color: var(--cp-text-muted, #526176);
  cursor: pointer;
  flex-shrink: 0;
}

.cp-copy-btn:hover {
  background: var(--cp-surface-muted, #f4f6f9);
  color: var(--cp-text, #080b0d);
}

.cp-copy-btn.is-copied {
  color: #006538;
}

.cp-copy-fallback-hint {
  font-size: 12px;
  line-height: 18px;
  color: var(--cp-warning, #8b4b00);
  background: var(--cp-warning-bg, #fff5de);
  border: 1px solid rgba(139, 75, 0, 0.25);
  border-radius: 8px;
  padding: 4px 8px;
  user-select: all;
}

.cp-addr-switch-btn {
  border: 1px solid var(--cp-border, #e3eaf0);
  border-radius: 6px;
  background: var(--cp-surface-muted, #f4f6f9);
  color: var(--cp-text-muted, #526176);
  font-size: 11px;
  font-weight: 600;
  padding: 1px 6px;
  cursor: pointer;
  flex-shrink: 0;
}

.cp-inst-spec-strip {
  display: grid;
  grid-template-columns: 1fr auto 1fr auto 1fr;
  align-items: center;
  min-height: 60px;
  padding: 8px 12px;
  border-radius: 12px;
  background: #f4f6f9;
}

.cp-inst-spec-col {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  padding: 0 8px;
  min-width: 0;
}

.cp-inst-spec-label {
  font-size: 12px;
  line-height: 16px;
  color: var(--cp-text-muted, #526176);
}

.cp-inst-spec-value {
  font-size: 16px;
  line-height: 22px;
  font-weight: 700;
  color: var(--cp-text, #080b0d);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

.cp-inst-spec-divider {
  width: 1px;
  height: 30px;
  background: #dce4ec;
}

.cp-inst-card-traffic {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.cp-inst-card-traffic-row {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
}

.cp-inst-card-traffic-label {
  font-size: 14px;
  color: var(--cp-text-muted, #526176);
}

.cp-inst-card-traffic-val {
  font-size: 14px;
  font-weight: 600;
  color: var(--cp-text, #080b0d);
  font-variant-numeric: tabular-nums;
}

.cp-inst-progress-track {
  width: 100%;
  height: 12px;
  border-radius: 999px;
  background: #eff2f6;
  overflow: hidden;
}

.cp-inst-progress-fill {
  height: 100%;
  border-radius: 999px;
  transition: width 220ms cubic-bezier(0.2, 0, 0, 1);
}

.cp-inst-progress-fill.is-green {
  background: #00bf82;
}

.cp-inst-progress-fill.is-purple {
  background: #909aff;
}

.cp-inst-progress-fill.is-warning {
  background: #ff9900;
}

.cp-inst-progress-note {
  font-size: 12px;
  color: var(--cp-text-muted, #526176);
}

.cp-inst-countdown-strip {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 10px;
  border-radius: 10px;
  background: #fff0f1;
  border: 1px solid #f9cbd0;
  color: #b4232e;
  font-size: 12px;
  font-weight: 600;
}

.cp-inst-countdown-text {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.cp-inst-countdown-link {
  border: 0;
  background: transparent;
  color: #b4232e;
  font-size: 12px;
  font-weight: 700;
  text-decoration: underline;
  cursor: pointer;
  padding: 0;
}

.cp-inst-card-footer {
  margin-top: auto;
  padding-top: 12px;
  border-top: 1px solid var(--cp-border, #e3eaf0);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.cp-inst-select-label {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}

.cp-inst-checkbox {
  width: 20px;
  height: 20px;
  margin: 0;
  accent-color: var(--cp-primary, #005747);
  cursor: pointer;
}

.cp-inst-card-actions {
  display: inline-flex;
  align-items: center;
  gap: 14px;
}

.cp-inst-detail-link {
  font-size: 15px;
  font-weight: 600;
  color: var(--cp-text, #080b0d);
  text-decoration: none;
  padding: 4px 6px;
  border-radius: 8px;
}

.cp-inst-detail-link:hover {
  color: var(--cp-primary, #005747);
  background: var(--cp-surface-muted, #f4f6f9);
}

.cp-inst-manage-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 4px 8px;
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: var(--cp-text, #080b0d);
  font-size: 15px;
  font-weight: 600;
  cursor: pointer;
}

.cp-inst-manage-btn:hover:not(:disabled) {
  color: var(--cp-primary, #005747);
  background: var(--cp-surface-muted, #f4f6f9);
}

.cp-inst-manage-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

@media (min-width: 768px) and (max-width: 1023px) {
  .cp-inst-select-label {
    min-width: 40px;
    min-height: 40px;
    margin: -8px 0 -8px -8px;
  }

  .cp-icon-btn,
  .cp-copy-btn,
  .cp-addr-switch-btn,
  .cp-inst-countdown-link,
  .cp-inst-manage-btn,
  .cp-inst-detail-link {
    width: auto;
    height: auto;
    min-width: 40px;
    min-height: 40px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
}

@media (max-width: 767px) {
  .cp-inst-select-label {
    min-width: 44px;
    min-height: 44px;
    margin: -10px 0 -10px -10px;
  }

  .cp-icon-btn,
  .cp-copy-btn,
  .cp-addr-switch-btn,
  .cp-inst-countdown-link,
  .cp-inst-manage-btn,
  .cp-inst-detail-link {
    width: auto;
    height: auto;
    min-width: 44px;
    min-height: 44px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
}
</style>
