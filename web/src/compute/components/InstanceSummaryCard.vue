<script setup lang="ts">
import { computed } from 'vue'
import type { RouteLocationRaw } from 'vue-router'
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
} from './instanceCard'

const props = defineProps<{
  instance: ApiSchemas['InstanceSummary']
  to?: RouteLocationRaw
}>()

const targetTo = computed<RouteLocationRaw>(
  () => props.to ?? `/instances/${props.instance.id}`,
)
const displayName = computed(() => getInstanceDisplayName(props.instance))
const regionLabel = computed(() => getInstanceRegionLabel(props.instance.region))
const addressInfo = computed(() => getInstanceAddressInfo(props.instance))
const stateMeta = computed(() => getInstanceStateMeta(props.instance.state))
const lockBadge = computed(() => getPrimaryLockBadge(props.instance.active_lock_types))
const traffic = computed(() => getTrafficProgress(props.instance))

const rightLabel = computed(() => {
  if (traffic.value.rawPercent !== null) {
    return `${traffic.value.rawPercent}%`
  }
  return traffic.value.isUnlimited ? traffic.value.usedLabel : '—'
})
</script>

<template>
  <RouterLink
    :to="targetTo"
    class="cp-inst-summary-card"
    :data-instance-id="instance.id"
    data-testid="instance-summary-card"
  >
    <div class="cp-inst-summary-head">
      <div class="cp-inst-summary-identity">
        <OsIcon
          :platform="instance.platform"
          :blueprint-id="instance.blueprint_id"
          :size="36"
        />
        <span class="cp-inst-summary-name" :title="displayName">{{ displayName }}</span>
      </div>

      <div class="cp-inst-summary-badges">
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
          data-testid="instance-summary-lock-badge"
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
      </div>
    </div>

    <div class="cp-inst-summary-meta cp-num">
      <span>{{ regionLabel }}</span>
      <span class="cp-meta-sep" aria-hidden="true">·</span>
      <span class="cp-inst-summary-ip">{{ addressInfo.label }}</span>
    </div>

    <div class="cp-inst-summary-traffic">
      <div class="cp-inst-summary-traffic-row">
        <span class="cp-inst-summary-traffic-label">流量</span>
        <span class="cp-inst-summary-traffic-val cp-num">{{ rightLabel }}</span>
      </div>

      <div
        v-if="traffic.percent !== null"
        class="cp-inst-progress-track"
        role="progressbar"
        :aria-valuenow="traffic.rawPercent ?? 0"
        aria-valuemin="0"
        aria-valuemax="100"
        :aria-label="`${displayName} 本月流量使用率 ${traffic.rawPercent ?? 0}%`"
      >
        <div
          class="cp-inst-progress-fill"
          :class="`is-${traffic.barTone}`"
          :style="{ width: `${traffic.percent}%` }"
        />
      </div>
      <div v-else class="cp-inst-progress-note">
        {{ traffic.isUnlimited ? `已用 ${traffic.usedLabel}（无配额上限）` : '暂无有效流量配额' }}
      </div>
    </div>
  </RouterLink>
</template>

<style scoped>
.cp-inst-summary-card {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 12px;
  min-height: 186px;
  padding: 20px 22px;
  border-radius: var(--cp-radius, 18px);
  border: 1px solid var(--cp-border, #e3eaf0);
  background: var(--cp-surface, #ffffff);
  box-shadow: 0 3px 8px rgba(22, 48, 69, 0.07), 0 1px 2px rgba(22, 48, 69, 0.04);
  color: inherit;
  text-decoration: none;
  transition: transform 160ms cubic-bezier(0.2, 0, 0, 1), box-shadow 160ms cubic-bezier(0.2, 0, 0, 1);
}

@media (hover: hover) and (pointer: fine) {
  .cp-inst-summary-card:not(.is-menu-open):not(:has([aria-expanded='true'])):hover {
    transform: translateY(-2px);
    box-shadow: 0 8px 20px rgba(22, 48, 69, 0.1), 0 2px 4px rgba(22, 48, 69, 0.05);
  }
}

@media (prefers-reduced-motion: reduce) {
  .cp-inst-summary-card {
    transition: none;
  }

  .cp-inst-summary-card:hover {
    transform: none;
  }
}

.cp-inst-summary-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-width: 0;
}

.cp-inst-summary-identity {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
  flex: 1;
}

.cp-inst-summary-name {
  font-size: 22px;
  line-height: 28px;
  font-weight: 700;
  color: var(--cp-text, #080b0d);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cp-inst-summary-badges {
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
  flex-shrink: 0;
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
  flex-shrink: 0;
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

.cp-inst-summary-meta {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 15px;
  line-height: 22px;
  color: var(--cp-text-muted, #526176);
  font-variant-numeric: tabular-nums;
  min-width: 0;
}

.cp-meta-sep {
  opacity: 0.6;
}

.cp-inst-summary-ip {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cp-inst-summary-traffic {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.cp-inst-summary-traffic-row {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
}

.cp-inst-summary-traffic-label {
  font-size: 14px;
  color: var(--cp-text-muted, #526176);
}

.cp-inst-summary-traffic-val {
  font-size: 15px;
  font-weight: 700;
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
</style>
