<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { consoleApi } from '../api'
import '../console.css'
import { formatDateTime, formatUtcDateTime } from '../helpers'

const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const userTimezone = computed(() => auth.state.user?.timezone || 'Asia/Shanghai')

const loading = ref(false)
const exporting = ref(false)
const localError = ref<ApiError | null>(null)
const items = ref<ApiSchemas['CloudApiLogItem'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta'] | null>(null)
const cursorStack = ref<string[]>([])
const currentCursor = ref<string | undefined>(undefined)

const accountId = ref('')
const throttledFilter = ref<'all' | 'true' | 'false'>('all')
const sortDir = ref<'asc' | 'desc'>('desc')
const exportFormat = ref<'csv' | 'jsonl'>('csv')
const exportJob = ref<ApiSchemas['LogExportJob'] | null>(null)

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
  void loadLogs(pagination.value.next_cursor)
}

function prevPage() {
  if (cursorStack.value.length === 0) return
  const prev = cursorStack.value.pop()
  void loadLogs(prev || undefined)
}

watch(isSuperAdmin, (admin) => {
  if (admin) void loadLogs()
})

onMounted(() => {
  if (isSuperAdmin.value) void loadLogs()
})
</script>

<template>
  <section class="cp-console-page" data-testid="cloud-api-logs-page">
    <div v-if="!isSuperAdmin" class="cp-card cp-notice-box cp-notice-danger" data-testid="admin-only-guard">
      <h1 style="margin: 0 0 6px; font-size: 18px">权限受限（仅超级管理员可访问）</h1>
      <p style="margin: 0 0 10px">
        云 API 调用日志包含全局云账号请求耗时、限流状态与 AWS Request ID，仅允许超级管理员查看或导出。
      </p>
      <router-link class="cp-btn cp-btn-sm" to="/logs/audit">返回个人操作审计日志</router-link>
    </div>

    <template v-else>
      <header class="cp-console-header">
        <div class="cp-console-title-group">
          <span class="cp-badge cp-badge-primary">仅超级管理员</span>
          <h1>云 API 调用日志</h1>
          <p class="cp-console-subtitle">
            追踪 AWS / DNS 接口调用耗时、限流标记（Throttled）、AWS Request ID 与脱敏错误码。
          </p>
        </div>
        <div class="cp-console-actions">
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
            {{ exporting ? '导出中…' : '导出日志' }}
          </button>
        </div>
      </header>

      <nav class="cp-tabs" aria-label="日志中心导航">
        <router-link class="cp-tab-btn" to="/logs/audit">操作审计日志</router-link>
        <router-link class="cp-tab-btn" to="/logs/logins">登录与安全事件</router-link>
        <router-link class="cp-tab-btn active" to="/logs/cloud-api">云 API 调用日志</router-link>
        <router-link class="cp-tab-btn" to="/logs/system">系统组件日志</router-link>
      </nav>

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

      <div class="cp-card">
        <div v-if="loading && items.length === 0" class="cp-empty-state">正在加载云 API 调用日志…</div>
        <div v-else-if="items.length === 0" class="cp-empty-state">暂无云 API 调用日志。</div>

        <template v-else>
          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>账号 / 区域</th>
                  <th>服务与操作</th>
                  <th>状态码 / 耗时</th>
                  <th>AWS Request ID / 错误码</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="row in items" :key="row.id" :data-testid="`capi-row-${row.id}`">
                  <td :title="formatUtcDateTime(row.occurred_at)">
                    {{ formatDateTime(row.occurred_at, userTimezone) }}
                  </td>
                  <td>
                    <code>{{ row.account_id }}</code>
                    <div class="cp-field-help">{{ row.region }}</div>
                  </td>
                  <td>
                    <strong>{{ row.service }}:{{ row.operation }}</strong>
                    <div v-if="row.job_id" class="cp-field-help">Job: <code>{{ row.job_id }}</code></div>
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
                    <div class="cp-field-help">{{ row.duration_ms }} ms</div>
                  </td>
                  <td>
                    <div v-if="row.aws_request_id"><code>{{ row.aws_request_id }}</code></div>
                    <div v-if="row.error_code" class="cp-field-help" style="color: var(--cp-danger)">
                      {{ row.error_code }}
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="cp-mobile-cards">
            <article v-for="row in items" :key="`m-${row.id}`" class="cp-mobile-card">
              <div class="cp-mobile-card-row">
                <strong>{{ row.service }}:{{ row.operation }}</strong>
                <span class="cp-badge">{{ row.status_code }}</span>
              </div>
              <div class="cp-mobile-card-row">
                <span>{{ row.account_id }} ({{ row.region }})</span>
                <span>{{ row.duration_ms }} ms</span>
              </div>
            </article>
          </div>

          <div class="cp-row-actions" style="margin-top: 12px; justify-content: flex-end">
            <button type="button" class="cp-btn cp-btn-sm" :disabled="cursorStack.length === 0" @click="prevPage">
              上一页
            </button>
            <button type="button" class="cp-btn cp-btn-sm" :disabled="!pagination?.has_more" @click="nextPage">
              下一页
            </button>
          </div>
        </template>
      </div>
    </template>
  </section>
</template>
