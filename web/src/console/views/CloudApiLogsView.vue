<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import { consoleApi } from '../api'
import ConsoleSubnav, { type ConsoleSubnavTab } from '../components/ConsoleSubnav.vue'
import '../console.css'
import { copyToClipboard, formatDateTime, formatUtcDateTime } from '../helpers'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const userTimezone = computed(() => auth.state.user?.timezone || 'Asia/Shanghai')

function queryStr(key: string): string {
  const raw = route.query[key]
  return typeof raw === 'string' ? raw : ''
}

const logTabs: readonly ConsoleSubnavTab[] = [
  { label: '操作审计日志', to: '/logs/audit' },
  { label: '登录与安全事件', to: '/logs/logins' },
  { label: '云 API 调用日志', to: '/logs/cloud-api' },
  { label: '系统组件日志', to: '/logs/system' },
]

const loading = ref(false)
const exporting = ref(false)
const localError = ref<ApiError | null>(null)
const items = ref<ApiSchemas['CloudApiLogItem'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta'] | null>(null)
const cursorStack = ref<string[]>([])
const currentCursor = ref<string | undefined>(queryStr('cursor') || undefined)
const expandedId = ref<string | null>(null)

const accountId = ref(queryStr('account_id'))
const rawThrottled = queryStr('throttled')
const throttledFilter = ref<'all' | 'true' | 'false'>(
  rawThrottled === 'true' || rawThrottled === 'false' ? rawThrottled : 'all',
)
const sortDir = ref<'asc' | 'desc'>(queryStr('sort_dir') === 'asc' ? 'asc' : 'desc')
const exportFormat = ref<'csv' | 'jsonl'>('csv')
const exportJob = ref<ApiSchemas['LogExportJob'] | null>(null)

function syncRouteQuery(cursor?: string) {
  const nextQuery: Record<string, string> = {}
  if (accountId.value.trim()) nextQuery.account_id = accountId.value.trim()
  if (throttledFilter.value !== 'all') nextQuery.throttled = throttledFilter.value
  if (sortDir.value !== 'desc') nextQuery.sort_dir = sortDir.value
  if (cursor) nextQuery.cursor = cursor
  void router.replace({ query: nextQuery })
}

async function loadLogs(cursor?: string) {
  if (!isSuperAdmin.value) return
  loading.value = true
  localError.value = null
  try {
    const res = await consoleApi.listCloudApiLogs({
      limit: 50,
      cursor,
      sort_by: 'occurred_at',
      sort_dir: sortDir.value,
      account_id: accountId.value.trim() || undefined,
      throttled: throttledFilter.value === 'all' ? undefined : throttledFilter.value === 'true',
    })
    items.value = res.items
    pagination.value = res.pagination
    currentCursor.value = cursor
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

function applyFilters() {
  cursorStack.value = []
  syncRouteQuery(undefined)
  void loadLogs(undefined)
}

async function triggerExport() {
  if (!isSuperAdmin.value) return
  exporting.value = true
  localError.value = null
  try {
    let job = await consoleApi.createLogExport({
      log_kind: 'cloud_api',
      format: exportFormat.value,
      filters: {
        ...(accountId.value.trim() ? { account_id: accountId.value.trim() } : {}),
        ...(throttledFilter.value !== 'all' ? { throttled: throttledFilter.value === 'true' } : {}),
      },
    })
    if ((job.status === 'queued' || job.status === 'running') && !job.download_url) {
      job = await consoleApi.getLogExport(job.id)
    }
    exportJob.value = job
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    exporting.value = false
  }
}

function nextPage() {
  if (!pagination.value?.next_cursor) return
  cursorStack.value.push(currentCursor.value ?? '')
  syncRouteQuery(pagination.value.next_cursor)
  void loadLogs(pagination.value.next_cursor)
}

function prevPage() {
  if (cursorStack.value.length === 0) return
  const prev = cursorStack.value.pop()
  syncRouteQuery(prev || undefined)
  void loadLogs(prev || undefined)
}

watch(isSuperAdmin, (admin) => {
  if (!admin) {
    items.value = []
    pagination.value = null
    return
  }
  void loadLogs(currentCursor.value)
})

onMounted(() => {
  if (isSuperAdmin.value) void loadLogs(currentCursor.value)
})
</script>

<template>
  <section class="cp-page" data-testid="cloud-api-logs-page">
    <div v-if="!isSuperAdmin" class="cp-card cp-notice-box cp-notice-danger" data-testid="admin-only-guard">
      <h1 style="margin: 0 0 6px; font-size: 18px">权限受限（仅超级管理员可访问）</h1>
      <p style="margin: 0 0 10px">
        云 API 调用日志包含全局云账号请求耗时、限流状态与 AWS Request ID，仅允许超级管理员查看或导出。
      </p>
      <RouterLink class="cp-btn cp-btn-sm" to="/logs/audit">返回个人操作审计日志</RouterLink>
    </div>

    <template v-else>
      <PageHeader
        title="云 API 调用日志"
        :count="items.length"
        subtitle="追踪 AWS / DNS 接口调用耗时、限流标记（Throttled）、AWS Request ID 与脱敏错误码"
      >
        <template #badge>
          <span class="cp-badge cp-badge-primary">仅超级管理员</span>
        </template>
        <template #actions>
          <select v-model="exportFormat" class="cp-input-inline" aria-label="导出格式">
            <option value="csv">CSV</option>
            <option value="jsonl">JSONL</option>
          </select>
          <button
            type="button"
            class="cp-btn cp-btn-primary"
            :disabled="exporting"
            data-testid="cloud-api-export-btn"
            @click="triggerExport"
          >
            <CpIcon name="download" :size="16" />
            <span>{{ exporting ? '导出中…' : '导出日志' }}</span>
          </button>
        </template>
      </PageHeader>

      <ConsoleSubnav :tabs="logTabs" aria-label="日志中心导航" />

      <div v-if="exportJob" class="cp-notice-box cp-notice-success" data-testid="cloud-api-export-result">
        <div class="cp-mobile-card-row" style="align-items: center">
          <span>导出任务 <code>{{ exportJob.id }}</code> 状态：<strong>{{ exportJob.status }}</strong></span>
          <a
            v-if="exportJob.download_url"
            class="cp-btn cp-btn-sm cp-btn-primary"
            :href="exportJob.download_url"
            download
          >
            下载导出文件
          </a>
        </div>
      </div>

      <form class="cp-filter-bar" @submit.prevent="applyFilters">
        <div class="cp-field-group">
          <label for="capi-account">云账号 ID</label>
          <input id="capi-account" v-model="accountId" type="text" class="cp-input-inline" placeholder="acc_..." data-testid="capi-filter-account" />
        </div>
        <div class="cp-field-group">
          <label for="capi-throttled">限流状态</label>
          <select id="capi-throttled" v-model="throttledFilter" class="cp-input-inline" data-testid="capi-filter-throttled">
            <option value="all">全部</option>
            <option value="true">仅限流 (Throttled)</option>
            <option value="false">未限流</option>
          </select>
        </div>
        <div class="cp-field-group">
          <label for="capi-sort">排序</label>
          <select id="capi-sort" v-model="sortDir" class="cp-input-inline">
            <option value="desc">最新优先</option>
            <option value="asc">最早优先</option>
          </select>
        </div>
        <button type="submit" class="cp-btn cp-btn-primary" :disabled="loading" data-testid="capi-filter-submit">
          筛选
        </button>
      </form>

      <ErrorBanner
        :error="localError"
        :allow-retry="true"
        @retry="loadLogs(currentCursor)"
        @dismiss="localError = null"
      />

      <div v-if="loading && items.length === 0" class="cp-form-stack" aria-busy="true">
        <div v-for="n in 4" :key="n" class="cp-skeleton-row" />
      </div>

      <EmptyState
        v-else-if="items.length === 0"
        icon="logs"
        title="暂无云 API 调用日志"
        description="当前筛选条件下尚无云 API 调用记录。"
      />

      <div v-else class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr>
                <th>时间</th>
                <th>账号 / 区域</th>
                <th>服务与操作</th>
                <th>状态码 / 耗时</th>
                <th>AWS Request ID / 错误码</th>
                <th>详情</th>
              </tr>
            </thead>
            <tbody>
              <template v-for="row in items" :key="row.id">
                <tr :data-testid="`capi-row-${row.id}`">
                  <td class="cp-num" :title="formatUtcDateTime(row.occurred_at)">
                    {{ formatDateTime(row.occurred_at, userTimezone) }}
                  </td>
                  <td>
                    <code class="cp-mono">{{ row.account_id }}</code>
                    <div class="cp-field-help">{{ row.region }}</div>
                  </td>
                  <td>
                    <strong>{{ row.service }}:{{ row.operation }}</strong>
                    <div v-if="row.job_id" class="cp-field-help">Job: <code class="cp-mono">{{ row.job_id }}</code></div>
                  </td>
                  <td>
                    <span
                      class="cp-badge"
                      :class="row.status_code >= 400 ? 'cp-badge-danger' : 'cp-badge-success'"
                    >
                      HTTP {{ row.status_code }}
                    </span>
                    <span v-if="row.throttled" class="cp-badge cp-badge-warning" style="margin-left: 4px">
                      Throttled
                    </span>
                    <div class="cp-field-help cp-num">{{ row.duration_ms }} ms</div>
                  </td>
                  <td>
                    <div v-if="row.aws_request_id" class="cp-row-actions">
                      <code class="cp-mono">{{ row.aws_request_id }}</code>
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-ghost"
                        aria-label="复制 AWS Request ID"
                        @click="copyToClipboard(row.aws_request_id)"
                      >
                        <CpIcon name="copy" :size="14" />
                      </button>
                    </div>
                    <div v-if="row.error_code" class="cp-field-help" style="color: var(--cp-danger)">
                      {{ row.error_code }}
                    </div>
                  </td>
                  <td>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      @click="expandedId = expandedId === row.id ? null : row.id"
                    >
                      {{ expandedId === row.id ? '收起' : '查看' }}
                    </button>
                  </td>
                </tr>
                <tr v-if="expandedId === row.id">
                  <td colspan="6">
                    <pre class="cp-code-box">{{ JSON.stringify(row, null, 2) }}</pre>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards" style="padding: 12px">
          <article v-for="row in items" :key="`m-${row.id}`" class="cp-mobile-card" :data-testid="`capi-mobile-card-${row.id}`">
            <div class="cp-mobile-card-row">
              <strong>{{ row.service }}:{{ row.operation }}</strong>
              <div class="cp-row-actions">
                <span class="cp-badge" :class="row.status_code >= 400 ? 'cp-badge-danger' : 'cp-badge-success'">
                  HTTP {{ row.status_code }}
                </span>
                <span v-if="row.throttled" class="cp-badge cp-badge-warning">Throttled</span>
              </div>
            </div>
            <div class="cp-mobile-card-row">
              <span class="cp-num" :title="formatUtcDateTime(row.occurred_at)">
                {{ formatDateTime(row.occurred_at, userTimezone) }}
              </span>
              <span class="cp-num">{{ row.duration_ms }} ms</span>
            </div>
            <div class="cp-mobile-card-row">
              <span>{{ row.account_id }} ({{ row.region }})</span>
              <span v-if="row.error_code" style="color: var(--cp-danger); font-size: 12px">{{ row.error_code }}</span>
            </div>
            <div class="cp-row-actions">
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :aria-expanded="expandedId === row.id"
                :data-testid="`capi-mobile-expand-${row.id}`"
                @click="expandedId = expandedId === row.id ? null : row.id"
              >
                {{ expandedId === row.id ? '收起详情' : '查看详情' }}
              </button>
            </div>
            <pre v-if="expandedId === row.id" class="cp-code-box" style="margin-top: 8px">{{ JSON.stringify(row, null, 2) }}</pre>
          </article>
        </div>

        <div class="cp-pagination" style="padding: 12px 16px">
          <span class="cp-field-help cp-num">本页 {{ items.length }} 条记录</span>
          <div class="cp-pagination-pages">
            <button type="button" class="cp-pagination-btn" :disabled="cursorStack.length === 0" @click="prevPage">
              上一页
            </button>
            <span class="cp-pagination-btn is-active" aria-current="page">{{ cursorStack.length + 1 }}</span>
            <button type="button" class="cp-pagination-btn" :disabled="!pagination?.has_more" @click="nextPage">
              下一页
            </button>
          </div>
        </div>
      </div>
    </template>
  </section>
</template>
