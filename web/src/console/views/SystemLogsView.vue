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

const logTabs: readonly ConsoleSubnavTab[] = [
  { label: '操作审计日志', to: '/logs/audit' },
  { label: '登录与安全事件', to: '/logs/logins' },
  { label: '云 API 调用日志', to: '/logs/cloud-api' },
  { label: '系统组件日志', to: '/logs/system' },
]

const loading = ref(false)
const exporting = ref(false)
const localError = ref<ApiError | null>(null)
const items = ref<ApiSchemas['SystemLogItem'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta'] | null>(null)
const cursorStack = ref<string[]>([])
const currentCursor = ref<string | undefined>(queryStr('cursor') || undefined)

const rawLevel = queryStr('level')
const levelFilter = ref<'' | 'info' | 'warn' | 'error'>(
  rawLevel === 'info' || rawLevel === 'warn' || rawLevel === 'error' ? rawLevel : '',
)
const sortDir = ref<'asc' | 'desc'>(queryStr('sort_dir') === 'asc' ? 'asc' : 'desc')
const expandedId = ref<string | null>(null)
const exportFormat = ref<'csv' | 'jsonl'>('jsonl')
const exportJob = ref<ApiSchemas['LogExportJob'] | null>(null)

function syncRouteQuery(cursor?: string) {
  const nextQuery: Record<string, string> = {}
  if (levelFilter.value) nextQuery.level = levelFilter.value
  if (sortDir.value !== 'desc') nextQuery.sort_dir = sortDir.value
  if (cursor) nextQuery.cursor = cursor
  void router.replace({ query: nextQuery })
}

async function loadLogs(cursor?: string) {
  if (!isSuperAdmin.value) return
  loading.value = true
  localError.value = null
  try {
    const res = await consoleApi.listSystemLogs({
      limit: 50,
      cursor,
      sort_by: 'occurred_at',
      sort_dir: sortDir.value,
      level: levelFilter.value || undefined,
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
      log_kind: 'system',
      format: exportFormat.value,
      filters: levelFilter.value ? { level: levelFilter.value } : undefined,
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
  <section class="cp-page" data-testid="system-logs-page">
    <div v-if="!isSuperAdmin" class="cp-card cp-notice-box cp-notice-danger" data-testid="admin-only-guard">
      <h1 style="margin: 0 0 6px; font-size: 18px">权限受限（仅超级管理员可访问）</h1>
      <p style="margin: 0 0 10px">
        系统组件日志包含运行时、采集器与任务调度器运行信息，仅允许超级管理员查看或导出。
      </p>
      <RouterLink class="cp-btn cp-btn-sm" to="/logs/audit">返回个人操作审计日志</RouterLink>
    </div>

    <template v-else>
      <PageHeader
        title="系统组件日志"
        :count="items.length"
        subtitle="查看运行时、指标采集器、队列调度器与通知投递模块的脱敏系统日志"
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
            data-testid="system-logs-export-btn"
            @click="triggerExport"
          >
            <CpIcon name="download" :size="16" />
            <span>{{ exporting ? '导出中…' : '导出日志' }}</span>
          </button>
        </template>
      </PageHeader>

      <ConsoleSubnav :tabs="logTabs" aria-label="日志中心导航" />

      <div v-if="exportJob" class="cp-notice-box cp-notice-success" data-testid="system-logs-export-result">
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
          <label for="syslog-level">日志级别</label>
          <select id="syslog-level" v-model="levelFilter" class="cp-input-inline" data-testid="syslog-level-select">
            <option value="">全部</option>
            <option value="info">INFO</option>
            <option value="warn">WARN</option>
            <option value="error">ERROR</option>
          </select>
        </div>
        <div class="cp-field-group">
          <label for="syslog-sort">排序</label>
          <select id="syslog-sort" v-model="sortDir" class="cp-input-inline">
            <option value="desc">最新优先</option>
            <option value="asc">最早优先</option>
          </select>
        </div>
        <button type="submit" class="cp-btn cp-btn-primary" :disabled="loading" data-testid="syslog-filter-submit">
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
        title="暂无系统组件日志"
        description="当前筛选条件下尚无系统组件日志记录。"
      />

      <div v-else class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr>
                <th>时间</th>
                <th>级别</th>
                <th>组件</th>
                <th>消息内容</th>
                <th>上下文</th>
              </tr>
            </thead>
            <tbody>
              <template v-for="row in items" :key="row.id">
                <tr :data-testid="`syslog-row-${row.id}`">
                  <td class="cp-num" :title="formatUtcDateTime(row.occurred_at)">
                    {{ formatDateTime(row.occurred_at, userTimezone) }}
                  </td>
                  <td>
                    <span
                      class="cp-badge"
                      :class="{
                        'cp-badge-danger': row.level === 'error',
                        'cp-badge-warning': row.level === 'warn',
                        'cp-badge-success': row.level === 'info',
                      }"
                    >
                      {{ row.level.toUpperCase() }}
                    </span>
                  </td>
                  <td><code class="cp-mono">{{ row.component }}</code></td>
                  <td class="cp-log-message-wrap" style="overflow-wrap: anywhere; word-break: break-word">{{ row.message }}</td>
                  <td>
                    <button
                      v-if="row.context"
                      type="button"
                      class="cp-btn cp-btn-sm"
                      @click="expandedId = expandedId === row.id ? null : row.id"
                    >
                      {{ expandedId === row.id ? '收起' : '查看' }}
                    </button>
                    <span v-else class="cp-field-help">—</span>
                  </td>
                </tr>
                <tr v-if="expandedId === row.id && row.context">
                  <td colspan="5">
                    <pre class="cp-code-box">{{ JSON.stringify(row.context, null, 2) }}</pre>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards" style="padding: 12px">
          <article v-for="row in items" :key="`m-${row.id}`" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <code class="cp-mono">{{ row.component }}</code>
              <span class="cp-badge">{{ row.level.toUpperCase() }}</span>
            </div>
            <p class="cp-log-message-wrap" style="margin: 0; font-size: 13px; overflow-wrap: anywhere; word-break: break-word">{{ row.message }}</p>
            <div class="cp-field-help cp-num">{{ formatDateTime(row.occurred_at, userTimezone) }}</div>
            <div v-if="row.context" class="cp-row-actions">
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :aria-expanded="expandedId === row.id"
                @click="expandedId = expandedId === row.id ? null : row.id"
              >
                {{ expandedId === row.id ? '收起上下文' : '查看上下文' }}
              </button>
            </div>
            <pre v-if="expandedId === row.id && row.context" class="cp-code-box" style="margin-top: 8px">{{ JSON.stringify(row.context, null, 2) }}</pre>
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
