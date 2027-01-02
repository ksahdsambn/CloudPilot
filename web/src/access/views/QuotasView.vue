<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import QuotaMetricCard from '../components/QuotaMetricCard.vue'
import { accessApi } from '../api'
import '../access.css'
import { formatMoney, formatUtcDateTime, ROLE_META } from '../helpers'

const auth = useAuthStore()
const loading = ref(true)
const localError = ref<ApiError | null>(null)
const quota = ref<ApiSchemas['UserQuota'] | null>(null)

const roleInfo = computed(() => {
  const role = auth.role.value
  return role ? ROLE_META[role] : null
})

async function loadMyQuotas() {
  loading.value = true
  localError.value = null
  try {
    quota.value = await accessApi.getMyQuotas()
    auth.markDataFresh()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  void loadMyQuotas()
})
</script>

<template>
  <section class="cp-page" aria-label="我的资源配额与用量">
    <PageHeader
      title="我的资源配额与用量"
      subtitle="实时展示已用、预留、上限与剩余配额及 UTC 重置时间；已入账延迟费用与已承诺预留费用分开核算。"
      :show-search-link="true"
      :show-bell-link="true"
    >
      <template #actions>
        <button type="button" class="cp-btn cp-btn-sm" @click="loadMyQuotas">
          <CpIcon name="refresh" :size="16" />
          <span>刷新</span>
        </button>
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" @dismiss="localError = null" />

    <div v-if="auth.isReadonly.value" class="cp-notice-box cp-notice-warning" data-testid="readonly-quota-banner">
      <strong>只读角色提示（readonly）：</strong>您当前为只读权限，仅可查看本人配额与已有资源用量，无法创建或变更云端资源。
    </div>

    <div v-if="loading" class="cp-skeleton-grid" role="status" aria-label="正在加载我的配额">
      <div v-for="i in 3" :key="i" class="cp-skeleton-card">
        <div class="cp-skeleton-line" style="width: 55%" />
        <div class="cp-skeleton-line" style="width: 85%" />
        <div class="cp-skeleton-line" style="width: 70%" />
      </div>
    </div>

    <div v-else-if="quota" class="cp-form-stack">
      <div class="cp-grid-3" data-testid="my-quota-metrics">
        <QuotaMetricCard title="实例存量台数" icon="instances" :metric="quota.instances" />
        <QuotaMetricCard
          title="每日创建次数"
          icon="plus"
          :metric="quota.daily_creates"
          reset-hint="每日 UTC 00:00 重置（删机不退还）"
        />
        <QuotaMetricCard
          title="月度流量配额"
          icon="traffic"
          :metric="quota.monthly_traffic_bytes"
          :is-bytes="true"
          reset-hint="每月 UTC 1 日 00:00 重置"
        />
        <QuotaMetricCard
          title="每日动态换 IP 次数"
          icon="swap"
          :metric="quota.daily_ip_rotations"
          reset-hint="每日 UTC 00:00 重置"
        />
        <QuotaMetricCard
          title="DDNS 绑定记录"
          icon="dns"
          :metric="quota.ddns_records"
          reset-hint="解绑后恢复"
        />

        <article class="cp-card-compact cp-form-stack" data-testid="my-budget-cost-card">
          <div class="cp-quota-budget-head">
            <span class="cp-quota-budget-icon" aria-hidden="true">
              <CpIcon name="wallet" :size="18" />
            </span>
            <h3 style="margin: 0; font-size: 15px;">预算、延迟入账与已承诺费用</h3>
          </div>
          <div class="cp-quota-budget-rows cp-num">
            <div class="cp-quota-budget-row">
              <span class="cp-field-help">月预算上限</span>
              <strong>{{ formatMoney(quota.monthly_budget) }}</strong>
            </div>
            <div class="cp-quota-budget-row">
              <span class="cp-field-help">已入账消费（Delayed Billed）</span>
              <strong data-testid="delayed-billed-cost">{{ formatMoney(quota.monthly_budget_used) }}</strong>
            </div>
            <div class="cp-quota-budget-row">
              <span class="cp-field-help">已承诺预留预计费用（Committed）</span>
              <strong data-testid="committed-reserved-cost">{{ formatMoney(quota.monthly_budget_reserved) }}</strong>
            </div>
            <div v-if="quota.monthly_budget_remaining" class="cp-quota-budget-row">
              <span class="cp-field-help">剩余可用预算</span>
              <strong>{{ formatMoney(quota.monthly_budget_remaining) }}</strong>
            </div>
            <div class="cp-quota-budget-row">
              <span class="cp-field-help">单机最高月单价上限</span>
              <strong>{{ formatMoney(quota.max_instance_price) }}</strong>
            </div>
          </div>
          <p class="cp-field-help">
            说明：AWS 账单存在入账延迟，系统将已承诺预留与已入账消费分开展示，并自动扣除重复项。
          </p>
        </article>
      </div>

      <article class="cp-card cp-form-stack" data-testid="my-quota-scope-card">
        <div class="cp-access-header" style="align-items: center;">
          <h2 style="margin: 0; font-size: 18px;">授权范围与安全权限</h2>
          <span v-if="roleInfo" :class="roleInfo.badgeClass">{{ roleInfo.label }}</span>
        </div>

        <div class="cp-grid-2">
          <div>
            <div class="cp-field-help" style="margin-bottom: 6px;">授权云账号 ID</div>
            <div class="cp-chip-list">
              <span v-for="acc in quota.allowed_account_ids" :key="acc" class="cp-badge">{{ acc }}</span>
              <span v-if="quota.allowed_account_ids.length === 0" class="cp-field-help">暂未分配授权账号</span>
            </div>
          </div>
          <div>
            <div class="cp-field-help" style="margin-bottom: 6px;">允许区域</div>
            <div class="cp-chip-list">
              <span v-for="reg in quota.allowed_regions" :key="reg" class="cp-badge cp-badge-primary cp-mono">{{ reg }}</span>
              <span v-if="quota.allowed_regions.length === 0" class="cp-field-help">未指定区域</span>
            </div>
          </div>
          <div>
            <div class="cp-field-help" style="margin-bottom: 6px;">允许套餐规格</div>
            <div class="cp-chip-list">
              <span v-for="b in quota.allowed_bundles" :key="b" class="cp-badge">{{ b }}</span>
              <span v-if="quota.allowed_bundles.length === 0" class="cp-field-help">不限/由管理员指定</span>
            </div>
          </div>
          <div>
            <div class="cp-field-help" style="margin-bottom: 6px;">允许镜像列表</div>
            <div class="cp-chip-list">
              <span v-for="bp in quota.allowed_blueprints" :key="bp" class="cp-badge">{{ bp }}</span>
              <span v-if="quota.allowed_blueprints.length === 0" class="cp-field-help">不限/由管理员指定</span>
            </div>
          </div>
        </div>

        <div class="cp-chip-list" style="padding-top: 12px; border-top: 1px solid var(--cp-border);">
          <span
            class="cp-badge"
            :class="quota.allow_destroy && !auth.isReadonly.value ? 'cp-badge-success' : 'cp-badge-danger'"
          >
            手动销毁实例：{{ quota.allow_destroy && !auth.isReadonly.value ? '✓ 允许' : '✕ 禁止' }}
          </span>
          <span
            class="cp-badge"
            :class="quota.allow_auto_destroy && !auth.isReadonly.value ? 'cp-badge-success' : 'cp-badge-warning'"
          >
            自动销毁策略：{{ quota.allow_auto_destroy && !auth.isReadonly.value ? '✓ 允许' : '✕ 禁止' }}
          </span>
          <span class="cp-badge cp-num">
            账号配额有效期：{{ quota.valid_until ? formatUtcDateTime(quota.valid_until) : '永久有效' }}
          </span>
        </div>
      </article>
    </div>
  </section>
</template>

<style scoped>
.cp-quota-budget-head {
  display: flex;
  align-items: center;
  gap: 10px;
}

.cp-quota-budget-icon {
  width: 34px;
  height: 34px;
  border-radius: 10px;
  background: var(--cp-primary-bg);
  color: var(--cp-primary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.cp-quota-budget-rows {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--cp-radius-sm);
  background: var(--cp-surface-muted);
}

.cp-quota-budget-row {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  font-size: 13px;
}
</style>
