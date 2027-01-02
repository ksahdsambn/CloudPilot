<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { announceStatus, markDataFresh, useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import IntegrationsModal from '../components/IntegrationsModal.vue'
import NotificationsNavTabs from '../components/NotificationsNavTabs.vue'
import { integrationsApi } from '../api'
import '../integrations.css'
import {
  DELIVERY_STATUS_META,
  formatUtcDateTime,
  redactPreviewText,
  SEVERITY_META,
  type NotificationDelivery,
  type SeverityLevel,
} from '../helpers'

const auth = useAuthStore()
const canWrite = computed(() => !auth.isReadonly.value)

const loading = ref(true)
const refreshing = ref(false)
const loadingMore = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
let loadSeq = 0

const deliveries = ref<NotificationDelivery[]>([])
const channels = ref<ApiSchemas['NotificationChannel'][]>([])
const nextCursor = ref<string | null>(null)
const hasMore = ref(false)

const statusFilter = ref<'' | NotificationDelivery['status']>('')
const severityFilter = ref<'' | SeverityLevel>('')
const searchQuery = ref('')

// Idempotent / double-click guarded resend state
const resendingIds = ref<Set<string>>(new Set())

// Expandable failure/detail drawer rows
const expandedIds = ref<Set<string>>(new Set())

// Local session acknowledgment tracking for alert review triage
const acknowledgedIds = ref<Set<string>>(new Set())

// Detail modal
const detailOpen = ref(false)
const detailLoading = ref(false)
const detailItem = ref<NotificationDelivery | null>(null)

// Unsubscribe token modal
const unsubOpen = ref(false)
const unsubBusy = ref(false)
const unsubForm = reactive({ token: '' })
const unsubError = ref('')

const channelMap = computed(() => {
  const m = new Map<string, ApiSchemas['NotificationChannel']>()
  for (const ch of channels.value) m.set(ch.id, ch)
  return m
})

const filteredDeliveries = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return deliveries.value.filter((d) => {
    if (statusFilter.value && d.status !== statusFilter.value) return false
    if (severityFilter.value && d.severity !== severityFilter.value) return false
    if (q) {
      const chName = channelMap.value.get(d.channel_id)?.name ?? ''
      const hay = `${d.title ?? ''} ${d.category} ${d.event_id} ${d.receipt_id ?? ''} ${chName}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
})

const summaryStats = computed(() => {
  let sent = 0
  let deferred = 0
  let failed = 0
  for (const d of deliveries.value) {
    if (d.status === 'accepted' || d.status === 'delivered') sent += 1
    else if (d.status === 'failed') failed += 1
    else deferred += 1
  }
  return { total: deliveries.value.length, sent, deferred, failed }
})

function channelLabel(channelId: string): string {
  const ch = channelMap.value.get(channelId)
  return ch ? `${ch.name} (${ch.kind})` : channelId
}

function isAcknowledged(id: string): boolean {
  return acknowledgedIds.value.has(id)
}

function toggleAcknowledge(id: string) {
  const next = new Set(acknowledgedIds.value)
  if (next.has(id)) {
    next.delete(id)
  } else {
    next.add(id)
  }
  acknowledgedIds.value = next
}

function isExpanded(id: string): boolean {
  return expandedIds.value.has(id)
}

function toggleExpanded(id: string) {
  const next = new Set(expandedIds.value)
  if (next.has(id)) {
    next.delete(id)
  } else {
    next.add(id)
  }
  expandedIds.value = next
}

function isResending(id: string): boolean {
  return resendingIds.value.has(id)
}

async function loadHistory(append = false, isRefresh = false) {
  const seq = ++loadSeq
  if (append) {
    loadingMore.value = true
  } else if (isRefresh && deliveries.value.length > 0) {
    refreshing.value = true
  } else {
    loading.value = true
  }
  localError.value = null
  try {
    const [hRes, chRes] = await Promise.all([
      integrationsApi.listNotificationHistory({
        limit: 50,
        cursor: append && nextCursor.value ? nextCursor.value : undefined,
        sort_by: 'created_at',
        sort_dir: 'desc',
        status: statusFilter.value || undefined,
      }),
      append ? Promise.resolve(null) : integrationsApi.listNotificationChannels({ limit: 100 }),
    ])
    if (seq !== loadSeq) return
    deliveries.value = append ? [...deliveries.value, ...hRes.items] : hRes.items
    nextCursor.value = hRes.pagination.next_cursor ?? null
    hasMore.value = hRes.pagination.has_more
    if (chRes) {
      channels.value = chRes.items
    }
    markDataFresh()
  } catch (err) {
    if (seq !== loadSeq) return
    if (err instanceof ApiError) localError.value = err
  } finally {
    if (seq === loadSeq) {
      loading.value = false
      refreshing.value = false
      loadingMore.value = false
    }
  }
}

async function openDetail(item: NotificationDelivery) {
  detailItem.value = item
  detailOpen.value = true
  detailLoading.value = true
  try {
    const fresh = await integrationsApi.getNotificationHistoryItem(item.id)
    detailItem.value = fresh
    deliveries.value = deliveries.value.map((d) => (d.id === fresh.id ? fresh : d))
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    detailLoading.value = false
  }
}

async function handleResend(item: NotificationDelivery) {
  if (!canWrite.value || resendingIds.value.has(item.id)) return
  const nextBusy = new Set(resendingIds.value)
  nextBusy.add(item.id)
  resendingIds.value = nextBusy
  localError.value = null
  try {
    const accepted = await integrationsApi.resendNotification(item.id)
    deliveries.value = deliveries.value.map((d) =>
      d.id === item.id ? { ...d, status: 'pending', attempt_count: d.attempt_count + 1 } : d,
    )
    notice.value = `已将告警消息「${redactPreviewText(item.title || item.category)}」重新加入发件箱队列（状态：${accepted.status}；仅重发消息，不重放云端动作）。`
    announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    const cleared = new Set(resendingIds.value)
    cleared.delete(item.id)
    resendingIds.value = cleared
  }
}

function closeUnsubscribeModal() {
  unsubOpen.value = false
  unsubForm.token = ''
  unsubError.value = ''
}

async function handleUnsubscribe() {
  if (unsubBusy.value) return
  unsubError.value = ''
  const token = unsubForm.token.trim()
  if (token.length < 16) {
    unsubError.value = '退订令牌长度至少为 16 个字符'
    return
  }
  unsubBusy.value = true
  localError.value = null
  try {
    const res = await integrationsApi.unsubscribeNotification({ token })
    notice.value = res.unsubscribed ? '已确认退订该通知订阅。' : '退订请求已处理。'
    announceStatus(notice.value, 'polite')
    closeUnsubscribeModal()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    unsubBusy.value = false
  }
}

function clearFilters() {
  searchQuery.value = ''
  statusFilter.value = ''
  severityFilter.value = ''
  void loadHistory(false, true)
}

onMounted(() => {
  void loadHistory(false, false)
})

onBeforeUnmount(() => {
  unsubForm.token = ''
  unsubError.value = ''
})
</script>

<template>
  <section class="cp-page" data-testid="notifications-history-view">
    <PageHeader
      title="告警事件与投递回执"
      :count="filteredDeliveries.length"
      :count-label="`共 ${filteredDeliveries.length} 条投递回执`"
      subtitle="查看发件箱脱敏消息预览、通道受理回执、重试次数与失败原因；支持仅重发消息（绝不重复执行云端资源操作）。"
    >
      <template #actions>
        <button type="button" class="cp-btn" data-testid="open-unsubscribe-btn" @click="unsubOpen = true">
          令牌退订
        </button>
        <button
          type="button"
          class="cp-btn cp-btn-primary"
          data-testid="refresh-history-btn"
          :disabled="loading || refreshing"
          :aria-busy="refreshing"
          @click="loadHistory(false, true)"
        >
          <CpIcon name="refresh" :size="16" />
          <span>{{ refreshing ? '刷新中…' : '刷新回执' }}</span>
        </button>
      </template>

      <template #below>
        <NotificationsNavTabs />
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" allow-retry @dismiss="localError = null" @retry="loadHistory(false, true)" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="history-notice">
      {{ notice }}
    </div>

    <div class="cp-stat-strip" aria-label="投递状态统计">
      <div class="cp-stat-tile">
        <div class="cp-stat-label">全部告警回执</div>
        <div class="cp-stat-value cp-num" data-testid="stat-total">{{ summaryStats.total }}</div>
      </div>
      <div class="cp-stat-tile">
        <div class="cp-stat-label">已发送 / 已受理 (sent)</div>
        <div class="cp-stat-value cp-num" style="color: var(--cp-success)" data-testid="stat-sent">{{ summaryStats.sent }}</div>
      </div>
      <div class="cp-stat-tile">
        <div class="cp-stat-label">待投递 / 抑制延迟 (deferred)</div>
        <div class="cp-stat-value cp-num" style="color: var(--cp-warning)" data-testid="stat-deferred">{{ summaryStats.deferred }}</div>
      </div>
      <div class="cp-stat-tile">
        <div class="cp-stat-label">投递失败 (failed)</div>
        <div class="cp-stat-value cp-num" style="color: var(--cp-danger)" data-testid="stat-failed">{{ summaryStats.failed }}</div>
      </div>
    </div>

    <div class="cp-card">
      <div class="cp-filter-bar">
        <div class="cp-filter-item">
          <label for="history-search-input">搜索脱敏摘要 / 事件 ID / 分类</label>
          <input
            id="history-search-input"
            v-model="searchQuery"
            type="search"
            class="cp-input"
            placeholder="输入标题关键字、分类或回执 ID"
            data-testid="history-search-input"
          />
        </div>
        <div class="cp-filter-item">
          <label for="history-status-filter">投递状态</label>
          <select
            id="history-status-filter"
            v-model="statusFilter"
            class="cp-select"
            data-testid="history-status-filter"
            @change="loadHistory(false, true)"
          >
            <option value="">全部状态</option>
            <option value="delivered">已送达 (delivered)</option>
            <option value="accepted">已受理 (accepted)</option>
            <option value="pending">待投递 (pending)</option>
            <option value="sending">投递中 (sending)</option>
            <option value="suppressed">免打扰抑制 (suppressed)</option>
            <option value="failed">投递失败 (failed)</option>
          </select>
        </div>
        <div class="cp-filter-item">
          <label for="history-severity-filter">严重级别</label>
          <select
            id="history-severity-filter"
            v-model="severityFilter"
            class="cp-select"
            data-testid="history-severity-filter"
          >
            <option value="">全部级别</option>
            <option value="critical">紧急 (critical)</option>
            <option value="high">高危 (high)</option>
            <option value="warning">警告 (warning)</option>
            <option value="info">信息 (info)</option>
          </select>
        </div>
      </div>
    </div>

    <div v-if="loading" class="cp-table-card" style="padding: 20px" aria-busy="true" data-testid="history-loading">
      <div class="cp-skeleton-line" style="width: 50%; margin-bottom: 12px" />
      <div class="cp-skeleton-row" style="margin-bottom: 10px" />
      <div class="cp-skeleton-row" />
    </div>

    <EmptyState
      v-else-if="filteredDeliveries.length === 0"
      icon="bell"
      :title="searchQuery || statusFilter || severityFilter ? '没有符合筛选条件的投递记录' : '暂无告警事件与投递回执'"
      :description="searchQuery || statusFilter || severityFilter ? '尝试清除筛选条件查看全部告警投递记录。' : '当发生实例、流量、DNS 或安全告警事件时，投递回执与脱敏失败原因将显示在此处。'"
      data-testid="history-empty"
    >
      <template #actions>
        <button
          v-if="searchQuery || statusFilter || severityFilter"
          type="button"
          class="cp-btn"
          @click="clearFilters"
        >
          清除筛选
        </button>
      </template>
    </EmptyState>

    <template v-else>
      <div class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table" aria-label="通知投递历史与回执">
            <thead>
              <tr>
                <th>告警事件 / 脱敏预览</th>
                <th>严重级别 / 分类</th>
                <th>目标渠道</th>
                <th>投递状态 / 重试</th>
                <th>回执与时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <template v-for="item in filteredDeliveries" :key="item.id">
                <tr :data-testid="`history-row-${item.id}`">
                  <td>
                    <strong class="cp-int-breakable">{{ redactPreviewText(item.title || item.category) }}</strong>
                    <div class="cp-field-help">
                      事件：<code>{{ item.event_id }}</code>
                      <span v-if="isAcknowledged(item.id)" class="cp-badge cp-badge-success" style="margin-left: 6px">
                        ✓ 已确认知悉
                      </span>
                    </div>
                    <div v-if="item.last_error" class="cp-field-error">
                      错误：{{ redactPreviewText(item.last_error) }}
                    </div>
                  </td>
                  <td>
                    <div class="cp-chip-list">
                      <span :class="SEVERITY_META[item.severity].badgeClass">
                        {{ SEVERITY_META[item.severity].icon }} {{ SEVERITY_META[item.severity].label }}
                      </span>
                      <span class="cp-badge">{{ item.category }}</span>
                    </div>
                  </td>
                  <td>{{ channelLabel(item.channel_id) }}</td>
                  <td>
                    <span :class="DELIVERY_STATUS_META[item.status].badgeClass" :data-testid="`history-status-${item.id}`">
                      {{ DELIVERY_STATUS_META[item.status].icon }} {{ DELIVERY_STATUS_META[item.status].label }}
                    </span>
                    <div class="cp-field-help cp-num">尝试次数：{{ item.attempt_count }}</div>
                  </td>
                  <td>
                    <div class="cp-field-help">回执：<code>{{ item.receipt_id || '—' }}</code></div>
                    <div class="cp-field-help cp-num">创建：{{ formatUtcDateTime(item.created_at) }}</div>
                    <div v-if="item.delivered_at" class="cp-field-help cp-num">
                      送达：{{ formatUtcDateTime(item.delivered_at) }}
                    </div>
                  </td>
                  <td>
                    <div class="cp-row-actions">
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm"
                        :aria-expanded="isExpanded(item.id)"
                        :data-testid="`expand-history-${item.id}`"
                        @click="toggleExpanded(item.id)"
                      >
                        <CpIcon :name="isExpanded(item.id) ? 'chevron-down' : 'chevron-right'" :size="14" />
                        <span>{{ isExpanded(item.id) ? '收起' : '展开' }}</span>
                      </button>
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm"
                        :data-testid="`inspect-history-${item.id}`"
                        @click="openDetail(item)"
                      >
                        回执详情
                      </button>
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm"
                        :data-testid="`ack-history-${item.id}`"
                        @click="toggleAcknowledge(item.id)"
                      >
                        {{ isAcknowledged(item.id) ? '取消确认' : '确认知悉' }}
                      </button>
                      <DisabledActionHint
                        :id="`resend-history-hint-${item.id}`"
                        :disabled="!canWrite"
                        reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                      >
                        <template #default="{ describedBy, title, disabled }">
                          <button
                            type="button"
                            class="cp-btn cp-btn-sm cp-btn-primary"
                            :data-testid="`resend-history-${item.id}`"
                            :disabled="disabled || isResending(item.id)"
                            :aria-busy="isResending(item.id)"
                            :aria-describedby="describedBy"
                            :title="title"
                            @click="handleResend(item)"
                          >
                            {{ isResending(item.id) ? '重发中…' : '仅重发消息' }}
                          </button>
                        </template>
                      </DisabledActionHint>
                    </div>
                  </td>
                </tr>
                <tr v-if="isExpanded(item.id)" :data-testid="`history-expanded-${item.id}`" class="cp-int-expanded-row">
                  <td colspan="6">
                    <div class="cp-int-expanded-drawer">
                      <div>
                        <span class="cp-int-kv-label">脱敏通知摘要：</span>
                        <code>{{ redactPreviewText(item.title || item.category) }}</code>
                      </div>
                      <div v-if="item.last_error">
                        <span class="cp-int-kv-label">脱敏失败原因：</span>
                        <code class="cp-field-error">{{ redactPreviewText(item.last_error) }}</code>
                      </div>
                      <div class="cp-field-help">
                        投递 ID：<code>{{ item.id }}</code> · 回执 ID：<code>{{ item.receipt_id || '暂无' }}</code>
                      </div>
                    </div>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>
      </div>

      <div class="cp-mobile-cards" aria-label="通知投递历史卡片">
        <article v-for="item in filteredDeliveries" :key="`m-${item.id}`" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong class="cp-int-breakable">{{ redactPreviewText(item.title || item.category) }}</strong>
            <span :class="SEVERITY_META[item.severity].badgeClass">
              {{ SEVERITY_META[item.severity].icon }} {{ item.severity }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">状态</span>
            <span :class="DELIVERY_STATUS_META[item.status].badgeClass">
              {{ DELIVERY_STATUS_META[item.status].label }} (重试 {{ item.attempt_count }})
            </span>
          </div>
          <div v-if="item.last_error" class="cp-field-error">
            {{ redactPreviewText(item.last_error) }}
          </div>
          <div class="cp-row-actions">
            <button type="button" class="cp-btn cp-btn-sm" @click="openDetail(item)">详情</button>
            <button
              type="button"
              class="cp-btn cp-btn-sm cp-btn-primary"
              :disabled="!canWrite || isResending(item.id)"
              @click="handleResend(item)"
            >
              {{ isResending(item.id) ? '重发中…' : '仅重发消息' }}
            </button>
          </div>
        </article>
      </div>

      <div v-if="hasMore" class="cp-row-actions" style="justify-content: center">
        <button
          type="button"
          class="cp-btn"
          :disabled="loadingMore"
          data-testid="load-more-history-btn"
          @click="loadHistory(true, false)"
        >
          {{ loadingMore ? '加载中…' : '加载更多历史回执' }}
        </button>
      </div>
    </template>

    <IntegrationsModal
      :open="detailOpen"
      title="告警投递回执详情"
      wide
      @close="detailOpen = false"
    >
      <div v-if="detailLoading" class="cp-skeleton-line" style="width: 80%" />
      <div v-if="detailItem" class="cp-form-stack">
        <div class="cp-grid-2">
          <div>
            <div class="cp-field-help">投递记录 ID</div>
            <code class="cp-int-breakable">{{ detailItem.id }}</code>
          </div>
          <div>
            <div class="cp-field-help">关联事件 ID</div>
            <code class="cp-int-breakable">{{ detailItem.event_id }}</code>
          </div>
          <div>
            <div class="cp-field-help">通道受理回执 ID</div>
            <code class="cp-int-breakable">{{ detailItem.receipt_id || '尚未取得回执' }}</code>
          </div>
          <div>
            <div class="cp-field-help">当前状态 / 重试次数</div>
            <strong class="cp-num">{{ DELIVERY_STATUS_META[detailItem.status].label }}（{{ detailItem.attempt_count }} 次）</strong>
          </div>
        </div>
        <div class="cp-field-group">
          <label>脱敏通知预览</label>
          <pre class="cp-code-box">{{ redactPreviewText(detailItem.title || detailItem.category) }}</pre>
        </div>
        <div v-if="detailItem.last_error" class="cp-field-group">
          <label>脱敏错误详情</label>
          <pre class="cp-code-box">{{ redactPreviewText(detailItem.last_error) }}</pre>
        </div>
      </div>
    </IntegrationsModal>

    <IntegrationsModal
      :open="unsubOpen"
      title="一次性令牌退订"
      @close="closeUnsubscribeModal"
    >
      <form class="cp-form-stack" @submit.prevent="handleUnsubscribe">
        <div class="cp-field-group">
          <label for="unsub-token-input">邮件 / 通知内附带的退订令牌</label>
          <input
            id="unsub-token-input"
            v-model="unsubForm.token"
            class="cp-input"
            placeholder="输入至少 16 位退订令牌"
            data-testid="unsub-token-input"
          />
        </div>
        <p v-if="unsubError" class="cp-field-error" role="alert" data-testid="unsub-error">{{ unsubError }}</p>
        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" data-testid="unsub-cancel-btn" @click="closeUnsubscribeModal">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="unsubBusy" data-testid="unsub-submit-btn">
            {{ unsubBusy ? '提交中…' : '确认退订' }}
          </button>
        </div>
      </form>
    </IntegrationsModal>
  </section>
</template>

<style scoped>
.cp-int-breakable {
  overflow-wrap: anywhere;
  word-break: break-word;
}

.cp-int-expanded-row td {
  background: var(--cp-surface-muted);
}

.cp-int-expanded-drawer {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 6px 4px;
  font-size: 13px;
}

.cp-int-kv-label {
  color: var(--cp-text-muted);
  font-weight: 600;
}
</style>
