<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { consoleApi } from '../api'
import '../console.css'
import { formatDateTime, formatUtcDateTime } from '../helpers'

const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const userTimezone = computed(() => auth.state.user?.timezone || 'Asia/Shanghai')

const loading = ref(true)
const exporting = ref(false)
const localError = ref<ApiError | null>(null)
const items = ref<ApiSchemas['LoginLogItem'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta'] | null>(null)
const cursorStack = ref<string[]>([])
const currentCursor = ref<string | undefined>(undefined)

const sortDir = ref<'asc' | 'desc'>('desc')
const filterMethod = ref('')
const filterResult = ref('')
const exportFormat = ref<'csv' | 'jsonl'>('csv')
const exportJob = ref<ApiSchemas['LogExportJob'] | null>(null)

const visibleItems = computed(() =>
  items.value.filter((item) => {
    if (filterMethod.value && item.method !== filterMethod.value) return false
    if (filterResult.value && item.result !== filterResult.value) return false
    return true
  }),
)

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

onMounted(() => {
  void loadLogs()
})
</script>

<template>
  <section class="cp-console-page" data-testid="login-logs-page">
    <header class="cp-console-header">
      <div class="cp-console-title-group">
        <span class="cp-badge cp-badge-primary">
          {{ isSuperAdmin ? '全量登录安全日志' : '个人登录安全日志' }}
        </span>
        <h1>登录与安全事件日志</h1>
        <p class="cp-console-subtitle">
          <template v-if="isSuperAdmin">
            查看全局密码、TOTP、Passkey 与恢复码登录记录、来源 IP 与限速事件。
          </template>
          <template v-else>
            仅展示本人账号的登录方式、来源 IP 与成功/失败/限速记录。
          </template>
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
          data-testid="login-export-btn"
          @click="triggerExport"
        >
          {{ exporting ? '导出中…' : '导出日志' }}
        </button>
      </div>
    </header>

    <nav class="cp-tabs" aria-label="日志中心导航">
      <router-link class="cp-tab-btn" to="/logs/audit">操作审计日志</router-link>
      <router-link class="cp-tab-btn active" to="/logs/logins">登录与安全事件</router-link>
      <router-link v-if="isSuperAdmin" class="cp-tab-btn" to="/logs/cloud-api">云 API 调用日志</router-link>
      <router-link v-if="isSuperAdmin" class="cp-tab-btn" to="/logs/system">系统组件日志</router-link>
    </nav>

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
        <label for="login-method">认证方式</label>
        <select id="login-method" v-model="filterMethod" class="cp-input-inline">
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
        <select id="login-result" v-model="filterResult" class="cp-input-inline">
          <option value="">全部</option>
          <option value="succeeded">成功 (succeeded)</option>
          <option value="failed">失败 (failed)</option>
          <option value="rate_limited">限速 (rate_limited)</option>
        </select>
      </div>
      <div class="cp-field-group">
        <label for="login-sort">排序</label>
        <select id="login-sort" v-model="sortDir" class="cp-input-inline" @change="cursorStack = []; loadLogs()">
          <option value="desc">最新优先</option>
          <option value="asc">最早优先</option>
        </select>
      </div>
      <button type="button" class="cp-btn" :disabled="loading" @click="loadLogs(currentCursor)">刷新</button>
    </div>

    <ErrorBanner
      :error="localError"
      :allow-retry="true"
      @retry="loadLogs(currentCursor)"
      @dismiss="localError = null"
    />

    <div class="cp-card">
      <div v-if="loading && items.length === 0" class="cp-empty-state">正在加载登录日志…</div>
      <div v-else-if="visibleItems.length === 0" class="cp-empty-state" data-testid="login-logs-empty">
        暂无登录安全事件记录。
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
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in visibleItems" :key="row.id" :data-testid="`login-row-${row.id}`">
                <td :title="formatUtcDateTime(row.occurred_at)">
                  {{ formatDateTime(row.occurred_at, userTimezone) }}
                </td>
                <td>
                  <strong>{{ row.identifier }}</strong>
                  <div v-if="row.user_id" class="cp-field-help"><code>{{ row.user_id }}</code></div>
                </td>
                <td><span class="cp-badge">{{ row.method }}</span></td>
                <td>
                  <code>{{ row.source_ip }}</code>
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
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards">
          <article v-for="row in visibleItems" :key="`m-${row.id}`" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ row.identifier }} ({{ row.method }})</strong>
              <span class="cp-badge">{{ row.result }}</span>
            </div>
            <div class="cp-mobile-card-row">
              <span>{{ formatDateTime(row.occurred_at, userTimezone) }}</span>
              <code>{{ row.source_ip }}</code>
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
  </section>
</template>
