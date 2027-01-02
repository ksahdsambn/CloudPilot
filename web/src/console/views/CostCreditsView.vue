<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import { consoleApi } from '../api'
import ConsoleSubnav, { type ConsoleSubnavTab } from '../components/ConsoleSubnav.vue'
import '../console.css'
import { COST_AVAILABILITY_META, formatDateTime, formatMoney } from '../helpers'

const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const userTimezone = computed(() => auth.state.user?.timezone || 'Asia/Shanghai')

const costTabs: readonly ConsoleSubnavTab[] = [
  { label: '成本总览', to: '/cost' },
  { label: 'AWS Credits', to: '/cost/credits' },
  { label: '预算与告警', to: '/cost/budgets' },
]

const loading = ref(true)
const localError = ref<ApiError | null>(null)
const data = ref<ApiSchemas['CreditsResponse'] | null>(null)

const availabilityMeta = computed(() =>
  data.value ? COST_AVAILABILITY_META[data.value.availability] : null,
)

const sortedCredits = computed(() => {
  const list = [...(data.value?.credits ?? [])]
  return list.sort((a, b) => {
    const ta = a.expires_at ? Date.parse(a.expires_at) : Number.POSITIVE_INFINITY
    const tb = b.expires_at ? Date.parse(b.expires_at) : Number.POSITIVE_INFINITY
    return ta - tb
  })
})

function getExpiryBadge(expiresAt?: string | null): { label: string; cls: string } {
  if (!expiresAt) return { label: '无到期限制', cls: 'cp-badge' }
  const ms = Date.parse(expiresAt)
  if (!Number.isFinite(ms)) return { label: '待核验', cls: 'cp-badge' }
  const diffDays = Math.ceil((ms - Date.now()) / 86400000)
  if (diffDays <= 0) return { label: '已过期', cls: 'cp-badge cp-badge-danger' }
  if (diffDays <= 14) return { label: `即将到期 (${diffDays} 天)`, cls: 'cp-badge cp-badge-warning' }
  return { label: `有效 (余 ${diffDays} 天)`, cls: 'cp-badge cp-badge-success' }
}

async function loadCredits() {
  loading.value = true
  localError.value = null
  try {
    data.value = await consoleApi.getCredits()
    if (data.value.updated_at) {
      auth.markDataFresh(data.value.updated_at)
    }
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  void loadCredits()
})
</script>

<template>
  <section class="cp-page" data-testid="cost-credits-page">
    <PageHeader
      title="AWS Credits 与付款余额"
      :count="sortedCredits.length"
      subtitle="按付款主体（Payer Account）去重并按到期时间排序；未提供或无权限时明确标示状态，绝不填零"
    >
      <template #badge>
        <span class="cp-badge cp-badge-primary">
          {{ isSuperAdmin ? '全局付款主体去重视图' : '个人可见赠金状态视图' }}
        </span>
      </template>
      <template #actions>
        <button type="button" class="cp-btn" :disabled="loading" data-testid="credits-refresh-btn" @click="loadCredits">
          <CpIcon name="refresh" :size="16" />
          <span>{{ loading ? '加载中…' : '刷新' }}</span>
        </button>
      </template>
    </PageHeader>

    <ConsoleSubnav :tabs="costTabs" aria-label="费用中心导航" />

    <ErrorBanner
      :error="localError"
      :allow-retry="true"
      @retry="loadCredits"
      @dismiss="localError = null"
    />

    <div v-if="loading && !data" class="cp-form-stack" aria-busy="true">
      <div v-for="n in 3" :key="n" class="cp-skeleton-row" />
    </div>

    <template v-else-if="data">
      <section class="cp-card">
        <div class="cp-console-header" style="margin-bottom: 12px">
          <div>
            <h2 style="margin: 0; font-size: 18px">可用状态与去重明细</h2>
            <p v-if="data.availability_note" class="cp-console-subtitle">{{ data.availability_note }}</p>
          </div>
          <span v-if="availabilityMeta" :class="availabilityMeta.badgeClass" data-testid="credits-availability-badge">
            <span aria-hidden="true">{{ availabilityMeta.icon }}</span>
            <span>{{ availabilityMeta.label }}</span>
          </span>
        </div>

        <div
          v-if="data.availability === 'permission_denied' || data.availability === 'unavailable' || data.availability === 'delayed'"
          class="cp-notice-box cp-notice-warning"
          style="margin-bottom: 12px"
          data-testid="credits-availability-warning"
        >
          {{ availabilityMeta?.description }}
          <template v-if="data.availability_note">（{{ data.availability_note }}）</template>
        </div>

        <EmptyState
          v-if="sortedCredits.length === 0"
          icon="wallet"
          title="暂无 AWS Credits 记录"
          :description="availabilityMeta?.description ?? '当前范围暂无 AWS Credits 赠金记录（未知值绝不填 0）。'"
          data-testid="credits-empty"
        />

        <div v-else class="cp-table-card">
          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>赠金名称</th>
                  <th>付款主体 (去重)</th>
                  <th>剩余额度</th>
                  <th>适用产品</th>
                  <th>共享状态</th>
                  <th>有效期</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="credit in sortedCredits" :key="credit.id" :data-testid="`credit-row-${credit.id}`">
                  <td>
                    <strong>{{ credit.credit_name }}</strong>
                    <div class="cp-field-help">ID: {{ credit.id }}</div>
                  </td>
                  <td><code class="cp-mono">{{ credit.source_payer_account_id }}</code></td>
                  <td class="cp-num"><strong>{{ formatMoney(credit.remaining_amount) }}</strong></td>
                  <td>
                    <div class="cp-chip-list">
                      <span v-for="prod in credit.applicable_products" :key="prod" class="cp-badge">
                        {{ prod }}
                      </span>
                      <span v-if="credit.applicable_products.length === 0" class="cp-field-help">全部适用</span>
                    </div>
                  </td>
                  <td><span class="cp-badge cp-badge-primary">{{ credit.shared_status }}</span></td>
                  <td>
                    <span :class="getExpiryBadge(credit.expires_at).cls">
                      {{ getExpiryBadge(credit.expires_at).label }}
                    </span>
                    <div v-if="credit.expires_at" class="cp-field-help cp-num">
                      {{ formatDateTime(credit.expires_at, userTimezone) }}
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="cp-mobile-cards" style="padding: 12px">
            <article v-for="credit in sortedCredits" :key="`m-${credit.id}`" class="cp-mobile-card">
              <div class="cp-mobile-card-row">
                <strong>{{ credit.credit_name }}</strong>
                <span :class="getExpiryBadge(credit.expires_at).cls">
                  {{ getExpiryBadge(credit.expires_at).label }}
                </span>
              </div>
              <div class="cp-mobile-card-row">
                <span>剩余额度</span>
                <strong class="cp-num">{{ formatMoney(credit.remaining_amount) }}</strong>
              </div>
              <div class="cp-mobile-card-row">
                <span>付款主体</span>
                <code class="cp-mono">{{ credit.source_payer_account_id }}</code>
              </div>
              <div class="cp-mobile-card-row">
                <span>共享状态</span>
                <span>{{ credit.shared_status }}</span>
              </div>
            </article>
          </div>
        </div>
      </section>
    </template>
  </section>
</template>
