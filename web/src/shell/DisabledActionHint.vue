<script setup lang="ts">
import { computed } from 'vue'
import CpIcon from '@/components/CpIcon.vue'

export type StandardDisabledReasonCode =
  | 'TRAFFIC_BREAKER_LOCKED'
  | 'PROTECTION_LOCKED'
  | 'STATIC_IP_OR_IPV6_ONLY'
  | 'MUTEX_JOB_RUNNING'
  | 'READONLY_OR_INSUFFICIENT_SCOPE'
  | 'EMERGENCY_CHANNEL_MISSING'
  | 'METRICS_STALE_OR_GAP'

const STANDARD_REASONS: Record<
  StandardDisabledReasonCode,
  { reason: string; actionLabel?: string; actionTo?: string }
> = {
  TRAFFIC_BREAKER_LOCKED: {
    reason: '当前处于流量熔断锁，需等待下个账期有效样本或管理员签发受控开机许可',
    actionLabel: '查看熔断锁',
    actionTo: '/traffic/breakers',
  },
  PROTECTION_LOCKED: {
    reason: '实例已开启销毁保护，请先解除保护锁并完成 5 分钟安全重认证',
    actionLabel: '前往解除保护',
  },
  STATIC_IP_OR_IPV6_ONLY: {
    reason: '当前实例使用静态 IP / 仅 IPv6，不支持动态公网 IPv4 轮换',
  },
  MUTEX_JOB_RUNNING: {
    reason: '正在执行互斥变更任务，完成后可继续操作',
    actionLabel: '查看任务进度',
    actionTo: '/automation/jobs',
  },
  READONLY_OR_INSUFFICIENT_SCOPE: {
    reason: '当前为只读角色（readonly）或令牌缺少对应范围，无权执行写操作',
  },
  EMERGENCY_CHANNEL_MISSING: {
    reason: '未检测到可用的紧急通知渠道，为防止无人值守误删，系统已阻止启用自动销毁',
    actionLabel: '配置通知渠道',
    actionTo: '/notifications/channels',
  },
  METRICS_STALE_OR_GAP: {
    reason: '指标数据超过 15 分钟未更新或存在缺口，已暂停百分比自动策略',
  },
}

const props = defineProps<{
  id: string
  disabled: boolean
  reason?: string
  reasonCode?: StandardDisabledReasonCode
  actionLabel?: string
  actionTo?: string
}>()

const preset = computed(() => (props.reasonCode ? STANDARD_REASONS[props.reasonCode] : undefined))
const resolvedReason = computed(() => props.reason || preset.value?.reason || '')
const resolvedActionLabel = computed(() => props.actionLabel || preset.value?.actionLabel)
const resolvedActionTo = computed(() => props.actionTo || preset.value?.actionTo)
const describedBy = computed(() =>
  props.disabled && resolvedReason.value ? `${props.id}-reason` : undefined,
)
</script>

<template>
  <span class="cp-disabled-wrap">
    <slot
      :described-by="describedBy"
      :title="disabled ? resolvedReason : undefined"
      :disabled="disabled"
    />
    <span
      v-if="disabled && resolvedReason"
      :id="`${id}-reason`"
      class="cp-disabled-reason"
      role="note"
      data-testid="disabled-action-reason"
    >
      <CpIcon name="info" :size="14" class="cp-disabled-icon" />
      <span>{{ resolvedReason }}</span>
      <RouterLink
        v-if="resolvedActionLabel && resolvedActionTo"
        :to="resolvedActionTo"
        class="cp-disabled-link"
        data-testid="disabled-action-link"
      >
        {{ resolvedActionLabel }}
      </RouterLink>
    </span>
  </span>
</template>

<style scoped>
.cp-disabled-wrap {
  display: inline-flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
}

.cp-disabled-reason {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  padding: 5px 10px;
  border-radius: 10px;
  background: var(--cp-warning-bg, #FFF5DE);
  border: 1px solid rgba(139, 75, 0, 0.25);
  font-size: 12px;
  line-height: 1.45;
  color: var(--cp-warning, #8B4B00);
}

.cp-disabled-icon {
  flex-shrink: 0;
}

.cp-disabled-link {
  margin-left: 2px;
  color: var(--cp-primary, #005747);
  font-weight: 600;
  text-decoration: underline;
  text-underline-offset: 2px;
}

@media (max-width: 1023px) {
  .cp-disabled-link {
    display: inline-flex;
    align-items: center;
    min-height: 40px;
    min-width: 40px;
  }
}

@media (max-width: 767px) {
  .cp-disabled-link {
    display: inline-flex;
    align-items: center;
    min-height: 44px;
    min-width: 44px;
  }
}
</style>
