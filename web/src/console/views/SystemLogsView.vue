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
const items = ref<ApiSchemas['SystemLogItem'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta'] | null>(null)
const cursorStack = ref<string[]>([])
const currentCursor = ref<string | undefined>(undefined)

const levelFilter = ref<'' | 'info' | 'warn' | 'error'>('')
const sortDir = ref<'asc' | 'desc'>('desc')
const expandedId = ref<string | null>(null)
const exportFormat = ref<'csv' | 'jsonl'>('jsonl')
const exportJob = ref<ApiSchemas['LogExportJob'] | null>(null)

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
  <section class="cp-console-page" data-testid="system-logs-page">
    <div v-if="!isSuperAdmin" class="cp-card cp-notice-box cp-notice-danger" data-testid="admin-only-guard">
      <h1 style="margin: 0 0 6px; font-size: 18px">权限受限（仅超级管理员可访问）</h1>
      <p style="margin: 0 0 10px">
        系统组件日志包含运行时、采集器与任务调度器运行信息，仅允许超级管理员查看或导出。
      </p>
      <router-link class="cp-btn cp-btn-sm" to="/logs/audit">返回个人操作审计日志</router-link>
    </div>

    <template v-else>
      <header class="cp-console-header">
        <div class="cp-console-title-group">
          <span class="cp-badge cp-badge-primary">仅超级管理员</span>
          <h1>系统组件日志</h1>
          <p class="cp-console-subtitle">
            查看运行时、指标采集器、队列调度器与通知投递模块的脱敏系统日志。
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
            data-testid="system-logs-export-btn"
            @click="triggerExport"
          >
            {{ exporting ? '导出中…' : '导出日志' }}
          </button>
        </div>
      </header>

      <nav class="cp-tabs" aria-label="日志中心导航">
        <router-link class="cp-tab-btn" to="/logs/audit">操作审计日志</router-link>
        <router-link class="cp-tab-btn" to="/logs/logins">登录与安全事件</router-link>
        <router-link class="cp-tab-btn" to="/logs/cloud-api">云 API 调用日志</router-link>
        <router-link class="cp-tab-btn active" to="/logs/system">系统组件日志</router-link>
      </nav>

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

      <div class="cp-card">
        <div v-if="loading && items.length === 0" class="cp-empty-state">正在加载系统组件日志…</div>
        <div v-else-if="items.length === 0" class="cp-empty-state">暂无系统组件日志。</div>

        <template v-else>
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
                    <td :title="formatUtcDateTime(row.occurred_at)">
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
                    <td><code>{{ row.component }}</code></td>
                    <td>{{ row.message }}</td>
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

          <div class="cp-mobile-cards">
            <article v-for="row in items" :key="`m-${row.id}`" class="cp-mobile-card">
              <div class="cp-mobile-card-row">
                <code>{{ row.component }}</code>
                <span class="cp-badge">{{ row.level.toUpperCase() }}</span>
              </div>
              <p style="margin: 0; font-size: 13px">{{ row.message }}</p>
              <div class="cp-field-help">{{ formatDateTime(row.occurred_at, userTimezone) }}</div>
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
