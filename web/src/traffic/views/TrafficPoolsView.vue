<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import TrafficSubnav from '../components/TrafficSubnav.vue'
import { trafficApi } from '../api'
import {
  COMPLETENESS_META,
  currentUtcMonth,
  formatBytesBinary,
  formatBytesDecimal,
  getRegionalAllowanceInfo,
  safeQuotaPercent,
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

let loadSeq = 0

async function loadPools() {
  if (!isAdmin.value) {
    loading.value = false
    return
  }
  const reqId = ++loadSeq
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
    if (reqId !== loadSeq) return
    pools.value = res.items
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (reqId !== loadSeq) return
    if (err instanceof ApiError) localError.value = err
  } finally {
    if (reqId === loadSeq) {
      loading.value = false
    }
  }
}

onMounted(() => {
  void loadPools()
})
</script>

<template>
  <section class="cp-page cp-traffic-page" aria-label="AWS 共享流量池">
    <PageHeader
      title="AWS 共享流量池"
      :count="isAdmin && !loading ? pools.length : null"
      count-label="共享流量池数量"
      subtitle="按 AWS Account ID、区域、等价套餐组（含双栈与 IPv6 归组）及 UTC 月份汇总；50% 半额区域严禁二次折半。"
      :show-search-link="true"
      :show-bell-link="true"
    >
      <template #badge>
        <span class="cp-badge cp-badge-primary">NET-02 仅超级管理员</span>
        <DataFreshnessBadge :updated-at="updatedAt" />
      </template>
      <template #actions>
        <button
          v-if="isAdmin"
          type="button"
          class="cp-btn cp-btn-sm"
          :disabled="loading"
          :aria-busy="loading"
          data-testid="refresh-pools-btn"
          @click="loadPools"
        >
          <CpIcon name="refresh" :size="15" />
          <span>{{ loading ? '刷新中…' : '刷新列表' }}</span>
        </button>
      </template>
      <template #below>
        <TrafficSubnav />
      </template>
    </PageHeader>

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
            <CpIcon name="filter" :size="15" />
            <span>筛选查询</span>
          </button>
        </div>
      </div>

      <div v-if="loading" class="cp-card" aria-busy="true">
        <div class="cp-form-stack">
          <div v-for="idx in 3" :key="idx" class="cp-skeleton-row" />
        </div>
      </div>

      <EmptyState
        v-else-if="pools.length === 0"
        title="暂无符合条件的共享流量池记录"
        description="请尝试调整 UTC 账期月份或账号筛选条件。"
        icon="globe"
      />

      <template v-else>
        <div class="cp-table-card">
          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>云账号 / 区域 / 额度口径</th>
                  <th>等价套餐组 & UTC 账期</th>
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
                    <div class="cp-field-help cp-num">UTC 月份：{{ pool.period }}</div>
                  </td>
                  <td>
                    <div class="cp-num">
                      <strong>{{ formatBytesBinary(pool.used_bytes) }}</strong>
                      <span v-if="pool.total_allowance_bytes > 0">
                        / {{ formatBytesBinary(pool.total_allowance_bytes) }}
                      </span>
                      <span v-else> / 额度未知或无限额</span>
                    </div>
                    <div
                      v-if="safeQuotaPercent(pool.used_bytes, pool.total_allowance_bytes)"
                      class="cp-progress-track"
                      style="margin: 6px 0; height: 10px"
                    >
                      <div
                        class="cp-progress-fill"
                        :class="{
                          warn: (safeQuotaPercent(pool.used_bytes, pool.total_allowance_bytes)?.barWidth ?? 0) >= 85,
                          danger: (safeQuotaPercent(pool.used_bytes, pool.total_allowance_bytes)?.barWidth ?? 0) >= 95,
                        }"
                        :style="{ width: `${safeQuotaPercent(pool.used_bytes, pool.total_allowance_bytes)?.barWidth ?? 0}%` }"
                      />
                    </div>
                    <div class="cp-field-help cp-num">
                      十进制 {{ formatBytesDecimal(pool.used_bytes) }}
                      <span v-if="pool.total_allowance_bytes > 0">
                        · 剩余 {{ formatBytesBinary(pool.remaining_bytes) }}
                      </span>
                      <span v-if="pool.calculation_basis"> · {{ pool.calculation_basis }}</span>
                    </div>
                  </td>
                  <td>
                    <span :class="COMPLETENESS_META[pool.completeness].badgeClass">
                      {{ COMPLETENESS_META[pool.completeness].label }}
                    </span>
                    <div
                      v-if="(pool.pending_verification_bytes ?? 0) > 0"
                      class="cp-field-help cp-num"
                      style="color: var(--cp-warning); margin-top: 4px"
                    >
                      待核验桶：{{ formatBytesBinary(pool.pending_verification_bytes) }}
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
              <span>套餐组 / UTC 账期</span>
              <span class="cp-num">{{ pool.bundle_equivalence_group }} ({{ pool.period }})</span>
            </div>
            <div class="cp-mobile-card-row">
              <span>已用 / 总额度</span>
              <strong class="cp-num">
                {{ formatBytesBinary(pool.used_bytes) }} /
                {{ pool.total_allowance_bytes > 0 ? formatBytesBinary(pool.total_allowance_bytes) : '无限额' }}
              </strong>
            </div>
            <div
              v-if="safeQuotaPercent(pool.used_bytes, pool.total_allowance_bytes)"
              class="cp-progress-track"
              style="height: 8px"
            >
              <div
                class="cp-progress-fill"
                :style="{ width: `${safeQuotaPercent(pool.used_bytes, pool.total_allowance_bytes)?.barWidth ?? 0}%` }"
              />
            </div>
            <RouterLink :to="`/traffic/pools/${pool.id}`" class="cp-btn cp-btn-sm cp-btn-primary">
              查看账本与逐台授权
            </RouterLink>
          </div>
        </div>
      </template>
    </template>
  </section>
</template>
