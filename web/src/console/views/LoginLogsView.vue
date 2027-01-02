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
import { formatDateTime, formatUtcDateTime } from '../helpers'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const userTimezone = computed(() => auth.state.user?.timezone || 'Asia/Shanghai')

function queryStr(key: string): string {
  const raw = route.query[key]
  return typeof raw === 'string' ? raw : ''
}

const logTabs = computed<ConsoleSubnavTab[]>(() => {
  const base: ConsoleSubnavTab[] = [
    { label: '操作审计日志', to: '/logs/audit' },
    { label: '登录与安全事件', to: '/logs/logins' },
  ]
  if (isSuperAdmin.value) {
    base.push(
      { label: '云 API 调用日志', to: '/logs/cloud-api' },
      { label: '系统组件日志', to: '/logs/system' },
    )
  }
  return base
})

const loading = ref(true)
const exporting = ref(false)
const localError = ref<ApiError | null>(null)
const items = ref<ApiSchemas['LoginLogItem'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta'] | null>(null)
const cursorStack = ref<string[]>([])
const currentCursor = ref<string | undefined>(queryStr('cursor') || undefined)

const sortDir = ref<'asc' | 'desc'>(queryStr('sort_dir') === 'asc' ? 'asc' : 'desc')
const filterMethod = ref(queryStr('method'))
const filterResult = ref(queryStr('result'))
const expandedId = ref<string | null>(null)
const exportFormat = ref<'csv' | 'jsonl'>('csv')
const exportJob = ref<ApiSchemas['LogExportJob'] | null>(null)

const hasLocalFilter = computed(() => Boolean(filterMethod.value || filterResult.value))

const visibleItems = computed(() =>
  items.value.filter((item) => {
    if (filterMethod.value && item.method !== filterMethod.value) return false
    if (filterResult.value && item.result !== filterResult.value) return false
    return true
  }),
)

function syncRouteQuery(cursor?: string) {
  const nextQuery: Record<string, string> = {}
  if (filterMethod.value) nextQuery.method = filterMethod.value
  if (filterResult.value) nextQuery.result = filterResult.value
  if (sortDir.value !== 'desc') nextQuery.sort_dir = sortDir.value
  if (cursor) nextQuery.cursor = cursor
  void router.replace({ query: nextQuery })
}

async function loadLogs(cursor?: string) {
  loading.value = true
  localError.value = null
  try {
    const res = await consoleApi.listLoginLogs({
      limit: 50,
      cursor,
      sort_by: 'occurred_at',
      sort_dir: sortDir.value,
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

async function triggerExport() {
  exporting.value = true
  localError.value = null
  try {
    let job = await consoleApi.createLogExport({
      log_kind: 'logins',
      format: exportFormat.value,
      filters: {
        ...(filterMethod.value ? { method: filterMethod.value } : {}),
        ...(filterResult.value ? { result: filterResult.value } : {}),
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

function handleSortChange() {
  cursorStack.value = []
  syncRouteQuery(undefined)
  void loadLogs(undefined)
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

watch([filterMethod, filterResult], () => {
  syncRouteQuery(currentCursor.value)
})

onMounted(() => {
  void loadLogs(currentCursor.value)
})
</script>

<template>
  <section class="cp-page" data-testid="login-logs-page">
    <PageHeader
      title="登录与安全事件日志"
      :count="visibleItems.length"
      :subtitle="
        isSuperAdmin
          ? '查看全局密码、TOTP、Passkey 与恢复码登录记录、来源 IP 与限速事件'
          : '仅展示本人账号的登录方式、来源 IP 与成功/失败/限速记录'
      "
    >
      <template #badge>
        <span class="cp-badge cp-badge-primary">
          {{ isSuperAdmin ? '全量安全日志' : '个人安全日志' }}
        </span>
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
          data-testid="login-export-btn"
          @click="triggerExport"
        >
          <CpIcon name="download" :size="16" />
          <span>{{ exporting ? '导出中…' : '导出日志' }}</span>
        </button>
      </template>
    </PageHeader>

    <ConsoleSubnav :tabs="logTabs" aria-label="日志中心导航" />

    <div v-if="exportJob" class="cp-notice-box cp-notice-success" data-testid="login-export-result">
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

    <div class="cp-filter-bar">
      <div class="cp-field-group">
        <label for="login-method">
          认证方式
          <span class="cp-badge" style="margin-left: 4px" data-testid="login-local-filter-badge">本页筛选</span>
        </label>
        <select id="login-method" v-model="filterMethod" class="cp-input-inline" data-testid="login-filter-method">
          <option value="">全部</option>
          <option value="password">密码</option>
          <option value="totp">TOTP</option>
          <option value="passkey">Passkey</option>
          <option value="recovery_code">恢复码</option>
          <option value="bootstrap">初始化引导</option>
        </select>
      </div>
      <div class="cp-field-group">
        <label for="login-result">登录结果</label>
        <select id="login-result" v-model="filterResult" class="cp-input-inline" data-testid="login-filter-result">
          <option value="">全部</option>
          <option value="succeeded">成功 (succeeded)</option>
          <option value="failed">失败 (failed)</option>
          <option value="rate_limited">限速 (rate_limited)</option>
        </select>
      </div>
      <div class="cp-field-group">
        <label for="login-sort">排序</label>
        <select id="login-sort" v-model="sortDir" class="cp-input-inline" @change="handleSortChange">
          <option value="desc">最新优先</option>
          <option value="asc">最早优先</option>
        </select>
      </div>
      <button type="button" class="cp-btn" :disabled="loading" @click="loadLogs(currentCursor)">
        <CpIcon name="refresh" :size="16" />
        <span>刷新</span>
      </button>
    </div>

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
      icon="shield"
      title="暂无登录安全事件记录"
      description="当前筛选条件下暂无登录事件。"
      data-testid="login-logs-empty"
    />

    <div v-else class="cp-table-card">
      <div v-if="visibleItems.length === 0" style="padding: 16px">
        <EmptyState
          icon="shield"
          title="本页筛选无匹配记录"
          :description="
            pagination?.has_more
              ? '当前页未命中本页筛选条件，可翻页继续查找或清空筛选条件。'
              : '当前页未命中认证方式或结果筛选条件，请调整或清空筛选条件。'
          "
          data-testid="login-logs-empty"
        />
      </div>

      <template v-else>
        <div class="cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr>
                <th>时间</th>
                <th>登录标识</th>
                <th>认证方式</th>
                <th>来源 IP / 客户端</th>
                <th>结果</th>
                <th>详情</th>
              </tr>
            </thead>
            <tbody>
              <template v-for="row in visibleItems" :key="row.id">
                <tr :data-testid="`login-row-${row.id}`">
                  <td class="cp-num" :title="formatUtcDateTime(row.occurred_at)">
                    {{ formatDateTime(row.occurred_at, userTimezone) }}
                  </td>
                  <td>
                    <strong>{{ row.identifier }}</strong>
                    <div v-if="row.user_id" class="cp-field-help"><code class="cp-mono">{{ row.user_id }}</code></div>
                  </td>
                  <td><span class="cp-badge">{{ row.method }}</span></td>
                  <td>
                    <code class="cp-mono">{{ row.source_ip }}</code>
                    <div v-if="row.user_agent" class="cp-field-help">{{ row.user_agent }}</div>
                  </td>
                  <td>
                    <span
                      class="cp-badge"
                      :class="{
                        'cp-badge-success': row.result === 'succeeded',
                        'cp-badge-warning': row.result === 'rate_limited',
                        'cp-badge-danger': row.result === 'failed',
                      }"
                    >
                      {{ row.result }}
                    </span>
                  </td>
                  <td>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :aria-expanded="expandedId === row.id"
                      :data-testid="`login-expand-${row.id}`"
                      @click="expandedId = expandedId === row.id ? null : row.id"
                    >
                      {{ expandedId === row.id ? '收起' : '查看' }}
                    </button>
                  </td>
                </tr>
                <tr v-if="expandedId === row.id" :data-testid="`login-detail-${row.id}`">
                  <td colspan="6">
                    <pre class="cp-code-box">{{ JSON.stringify({
                      id: row.id,
                      occurred_at: row.occurred_at,
                      user_id: row.user_id,
                      identifier: row.identifier,
                      method: row.method,
                      source_ip: row.source_ip,
                      user_agent: row.user_agent,
                      result: row.result,
                    }, null, 2) }}</pre>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards" style="padding: 12px">
          <article v-for="row in visibleItems" :key="`m-${row.id}`" class="cp-mobile-card" :data-testid="`login-mobile-card-${row.id}`">
            <div class="cp-mobile-card-row">
              <strong>{{ row.identifier }} ({{ row.method }})</strong>
              <span class="cp-badge">{{ row.result }}</span>
            </div>
            <div class="cp-mobile-card-row">
              <span class="cp-num">{{ formatDateTime(row.occurred_at, userTimezone) }}</span>
              <code class="cp-mono">{{ row.source_ip }}</code>
            </div>
            <div v-if="row.user_id" class="cp-field-help">
              用户 ID：<code class="cp-mono">{{ row.user_id }}</code>
            </div>
            <div v-if="row.user_agent" class="cp-field-help cp-log-message-wrap">
              UA：{{ row.user_agent }}
            </div>
            <div class="cp-row-actions">
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :aria-expanded="expandedId === row.id"
                :data-testid="`login-mobile-expand-${row.id}`"
                @click="expandedId = expandedId === row.id ? null : row.id"
              >
                {{ expandedId === row.id ? '收起详情' : '查看详情' }}
              </button>
            </div>
            <pre v-if="expandedId === row.id" class="cp-code-box" style="margin-top: 8px">{{ JSON.stringify(row, null, 2) }}</pre>
          </article>
        </div>
      </template>

      <div class="cp-pagination" style="padding: 12px 16px">
        <span class="cp-field-help cp-num">
          本页 {{ visibleItems.length }}<template v-if="hasLocalFilter"> / {{ items.length }}</template> 条记录
          <span v-if="hasLocalFilter" class="cp-badge" style="margin-left: 6px">本页筛选</span>
        </span>
        <div class="cp-pagination-pages">
          <button type="button" class="cp-pagination-btn" :disabled="cursorStack.length === 0" data-testid="login-prev-btn" @click="prevPage">
            上一页
          </button>
          <span class="cp-pagination-btn is-active" aria-current="page">{{ cursorStack.length + 1 }}</span>
          <button type="button" class="cp-pagination-btn" :disabled="!pagination?.has_more" data-testid="login-next-btn" @click="nextPage">
            下一页
          </button>
        </div>
      </div>
    </div>
  </section>
</template>
