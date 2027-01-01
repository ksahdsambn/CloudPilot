<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import TrafficSubnav from '../components/TrafficSubnav.vue'
import { trafficApi } from '../api'
import {
  COMPLETENESS_META,
  currentUtcMonth,
  formatBytesDecimal,
  formatBytesDual,
  getRegionalAllowanceInfo,
} from '../helpers'
import '../traffic.css'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)

const loading = ref(true)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)

const pools = ref<ApiSchemas['SharedTrafficPool'][]>([])
const accountFilter = ref('')
const periodFilter = ref(currentUtcMonth())
const sortBy = ref<'period' | 'region' | 'used_bytes'>('period')
const sortDir = ref<'asc' | 'desc'>('desc')

function poolPct(pool: ApiSchemas['SharedTrafficPool']): number {
  if (!pool.total_allowance_bytes || pool.total_allowance_bytes <= 0) return 0
  return Math.min(100, Math.max(0, (pool.used_bytes / pool.total_allowance_bytes) * 100))
}

async function loadPools() {
  if (!isAdmin.value) {
    loading.value = false
    return
  }
  loading.value = true
  localError.value = null
  try {
    const res = await trafficApi.listSharedPools({
      limit: 100,
      account_id: accountFilter.value.trim() || undefined,
      period: periodFilter.value.trim() || undefined,
      sort_by: sortBy.value,
      sort_dir: sortDir.value,
    })
    pools.value = res.items
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  void loadPools()
})
</script>

<template>
  <section class="cp-traffic-page" aria-labelledby="traffic-pools-heading">
    <div class="cp-traffic-header">
      <div class="cp-traffic-title-group">
        <span class="cp-badge cp-badge-primary">NET-02 仅超级管理员</span>
        <h1 id="traffic-pools-heading">AWS 共享流量池列表</h1>
        <p class="cp-traffic-subtitle">
          按 AWS Account ID、区域、等价套餐组（含双栈与 IPv6 归组）及 UTC 月份汇总；50% 半额区域严禁二次折半。
        </p>
      </div>
      <div class="cp-traffic-actions">
        <DataFreshnessBadge :updated-at="updatedAt" />
        <button
          v-if="isAdmin"
          type="button"
          class="cp-btn cp-btn-sm"
          :disabled="loading"
          @click="loadPools"
        >
          刷新列表
        </button>
      </div>
    </div>

    <TrafficSubnav />

    <div
      v-if="!isAdmin"
      class="cp-notice-box cp-notice-danger"
      role="alert"
      data-testid="pools-forbidden-notice"
    >
      仅超级管理员（super_admin）可查看与管理 AWS 共享流量池账本。
    </div>

    <template v-else>
      <ErrorBanner :error="localError" allow-retry @retry="loadPools" @dismiss="localError = null" />

      <div class="cp-card">
        <div class="cp-filter-bar">
          <div class="cp-filter-item cp-field-group">
            <label for="pool-account-filter">AWS 账号 / 面板账号 ID</label>
            <input
              id="pool-account-filter"
              v-model="accountFilter"
              type="text"
              class="cp-input"
              placeholder="可选：按账号 ID 筛选"
            />
          </div>
          <div class="cp-filter-item cp-field-group">
            <label for="pool-period-filter">UTC 账期月份</label>
            <input
              id="pool-period-filter"
              v-model="periodFilter"
              type="month"
              class="cp-input"
              data-testid="pool-period-input"
            />
          </div>
          <div class="cp-filter-item cp-field-group">
            <label for="pool-sort-by">排序字段</label>
            <select id="pool-sort-by" v-model="sortBy" class="cp-select">
              <option value="period">UTC 账期</option>
              <option value="region">区域</option>
              <option value="used_bytes">已用流量</option>
            </select>
          </div>
          <div class="cp-filter-item cp-field-group">
            <label for="pool-sort-dir">排序方向</label>
            <select id="pool-sort-dir" v-model="sortDir" class="cp-select">
              <option value="desc">降序</option>
              <option value="asc">升序</option>
            </select>
          </div>
          <button
            type="button"
            class="cp-btn cp-btn-primary cp-btn-sm"
            data-testid="filter-pools-btn"
            @click="loadPools"
          >
            筛选查询
          </button>
        </div>
      </div>

      <div class="cp-card">
        <div v-if="loading">
          <div class="cp-skeleton-line" style="width: 75%; margin-bottom: 8px" />
          <div class="cp-skeleton-line" style="width: 55%" />
        </div>
        <div v-else-if="pools.length === 0" class="cp-empty-state">
          暂无符合条件的共享流量池记录
        </div>
        <template v-else>
          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>云账号 / 区域 / 额度口径</th>
                  <th>等价套餐组 & 账期</th>
                  <th>并存额度 / 已用 / 剩余</th>
                  <th>待核验 & 完整度</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="pool in pools" :key="pool.id" :data-testid="`pool-row-${pool.id}`">
                  <td>
                    <strong>{{ pool.account_alias || pool.account_id }}</strong>
                    <div class="cp-row-actions" style="margin-top: 4px">
                      <code>{{ pool.region }}</code>
                      <span :class="getRegionalAllowanceInfo(pool.region).badgeClass">
                        {{ getRegionalAllowanceInfo(pool.region).badgeLabel }}
                      </span>
                    </div>
                  </td>
                  <td>
                    <div><code>{{ pool.bundle_equivalence_group }}</code></div>
                    <div class="cp-field-help">UTC 月份：{{ pool.period }}</div>
                  </td>
                  <td>
                    <div>
                      {{ formatBytesDual(pool.used_bytes) }} / {{ formatBytesDecimal(pool.total_allowance_bytes) }}
                    </div>
                    <div class="cp-progress-track" style="margin: 6px 0">
                      <div
                        class="cp-progress-fill"
                        :class="{ warn: poolPct(pool) >= 85, danger: poolPct(pool) >= 95 }"
                        :style="{ width: `${poolPct(pool)}%` }"
                      />
                    </div>
                    <div class="cp-field-help">
                      剩余：{{ formatBytesDecimal(pool.remaining_bytes) }}
                      <span v-if="pool.calculation_basis"> · {{ pool.calculation_basis }}</span>
                    </div>
                  </td>
                  <td>
                    <span :class="COMPLETENESS_META[pool.completeness].badgeClass">
                      {{ COMPLETENESS_META[pool.completeness].label }}
                    </span>
                    <div
                      v-if="(pool.pending_verification_bytes ?? 0) > 0"
                      class="cp-field-help"
                      style="color: var(--cp-warning); margin-top: 4px"
                    >
                      待核验桶：{{ formatBytesDecimal(pool.pending_verification_bytes) }}
                    </div>
                  </td>
                  <td>
                    <RouterLink
                      :to="`/traffic/pools/${pool.id}`"
                      class="cp-btn cp-btn-sm cp-btn-primary"
                      :data-testid="`pool-detail-link-${pool.id}`"
                    >
                      账本与授权详情
                    </RouterLink>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="cp-mobile-cards">
            <div v-for="pool in pools" :key="pool.id" class="cp-mobile-card">
              <div class="cp-mobile-card-row">
                <strong>{{ pool.account_alias || pool.account_id }} · {{ pool.region }}</strong>
                <span :class="getRegionalAllowanceInfo(pool.region).badgeClass">
                  {{ getRegionalAllowanceInfo(pool.region).badgeLabel }}
                </span>
              </div>
              <div class="cp-mobile-card-row">
                <span>套餐组 / 账期</span>
                <span>{{ pool.bundle_equivalence_group }} ({{ pool.period }})</span>
              </div>
              <div class="cp-mobile-card-row">
                <span>已用 / 总额度</span>
                <strong>{{ formatBytesDecimal(pool.used_bytes) }} / {{ formatBytesDecimal(pool.total_allowance_bytes) }}</strong>
              </div>
              <RouterLink :to="`/traffic/pools/${pool.id}`" class="cp-btn cp-btn-sm cp-btn-primary">
                查看账本与逐台授权
              </RouterLink>
            </div>
          </div>
        </template>
      </div>
    </template>
  </section>
</template>
