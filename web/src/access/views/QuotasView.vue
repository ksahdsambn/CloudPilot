<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import QuotaMetricCard from '../components/QuotaMetricCard.vue'
import { accessApi } from '../api'
import '../access.css'
import { formatMoney, formatUtcDateTime, ROLE_META } from '../helpers'

const auth = useAuthStore()
const loading = ref(true)
const updatedAt = ref<string | null>(null)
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
    updatedAt.value = new Date().toISOString()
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
  <section class="cp-access-page" aria-label="我的资源配额与用量">
    <header class="cp-access-header">
      <div class="cp-access-title-group">
        <span class="cp-badge cp-badge-primary">个人配额视图 · ID-03</span>
        <h1>我的资源配额与用量</h1>
        <p class="cp-access-subtitle">
          实时展示已用、预留、剩余配额与 UTC 重置时间；已入账延迟费用与已承诺预留费用分别核算。
        </p>
      </div>
      <div class="cp-access-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="配额快照" />
        <button type="button" class="cp-btn cp-btn-sm" @click="loadMyQuotas">刷新</button>
      </div>
    </header>

    <ErrorBanner :error="localError" @dismiss="localError = null" />

    <div v-if="auth.isReadonly.value" class="cp-notice-box cp-notice-warning" data-testid="readonly-quota-banner">
      <strong>只读角色提示（readonly）：</strong>您当前为只读权限，仅可查看本人配额与已有资源用量，无法创建或变更云端资源。
    </div>

    <div v-if="loading" class="cp-card cp-form-stack" role="status">
      <div class="cp-skeleton-line" style="width: 55%" />
      <div class="cp-skeleton-line" style="width: 85%" />
      <div class="cp-skeleton-line" style="width: 70%" />
    </div>

    <div class="cp-form-stack" v-else-if="quota">
      <div class="cp-grid-3" data-testid="my-quota-metrics">
        <QuotaMetricCard title="实例存量台数" :metric="quota.instances" />
        <QuotaMetricCard title="每日创建次数" :metric="quota.daily_creates" reset-hint="每日 UTC 00:00 重置（删机不退还）" />
        <QuotaMetricCard title="月度流量配额" :metric="quota.monthly_traffic_bytes" :is-bytes="true" reset-hint="每月 UTC 1 日 00:00 重置" />
        <QuotaMetricCard title="每日动态换 IP 次数" :metric="quota.daily_ip_rotations" reset-hint="每日 UTC 00:00 重置" />
        <QuotaMetricCard title="DDNS 绑定记录" :metric="quota.ddns_records" reset-hint="解绑后恢复" />

        <article class="cp-card cp-form-stack" data-testid="my-budget-cost-card">
          <h3 style="margin: 0; font-size: 14px;">预算、延迟入账与已承诺费用</h3>
          <div class="cp-access-header" style="align-items: center;">
            <span class="cp-field-help">月预算上限</span>
            <strong>{{ formatMoney(quota.monthly_budget) }}</strong>
          </div>
          <div class="cp-access-header" style="align-items: center;">
            <span class="cp-field-help">已入账消费（延迟数据 Delayed Billed）</span>
            <strong data-testid="delayed-billed-cost">{{ formatMoney(quota.monthly_budget_used) }}</strong>
          </div>
          <div class="cp-access-header" style="align-items: center;">
            <span class="cp-field-help">已承诺预留预计费用（Committed）</span>
            <strong data-testid="committed-reserved-cost">{{ formatMoney(quota.monthly_budget_reserved) }}</strong>
          </div>
          <div class="cp-access-header" style="align-items: center;">
            <span class="cp-field-help">单机最高月单价上限</span>
            <strong>{{ formatMoney(quota.max_instance_price) }}</strong>
          </div>
          <p class="cp-field-help">
            说明：AWS 账单存在入账延迟，系统将已承诺预留与已入账消费分开展示，并自动扣除重复项。
          </p>
        </article>
      </div>

      <article class="cp-card cp-form-stack" data-testid="my-quota-scope-card">
        <div class="cp-access-header" style="align-items: center;">
          <h2 style="margin: 0; font-size: 16px;">授权范围与安全权限</h2>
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
              <span v-for="reg in quota.allowed_regions" :key="reg" class="cp-badge cp-badge-primary">{{ reg }}</span>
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

        <div class="cp-chip-list" style="padding-top: 8px; border-top: 1px solid var(--cp-border);">
          <span class="cp-badge" :class="quota.allow_destroy && !auth.isReadonly.value ? 'cp-badge-success' : 'cp-badge-danger'">
            手动销毁实例：{{ quota.allow_destroy && !auth.isReadonly.value ? '✓ 允许' : '✕ 禁止' }}
          </span>
          <span class="cp-badge" :class="quota.allow_auto_destroy && !auth.isReadonly.value ? 'cp-badge-success' : 'cp-badge-warning'">
            自动销毁策略：{{ quota.allow_auto_destroy && !auth.isReadonly.value ? '✓ 允许' : '✕ 禁止' }}
          </span>
          <span class="cp-badge">
            账号配额有效期：{{ quota.valid_until ? formatUtcDateTime(quota.valid_until) : '永久有效' }}
          </span>
        </div>
      </article>
    </div>
  </section>
</template>
