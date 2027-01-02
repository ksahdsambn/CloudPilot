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
const items = ref<ApiSchemas['AuditLogItem'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta'] | null>(null)
const cursorStack = ref<string[]>([])
const currentCursor = ref<string | undefined>(queryStr('cursor') || undefined)

// Filters (restored from route query)
const filterAction = ref(queryStr('action'))
const filterActor = ref(queryStr('actor'))
const filterResourceId = ref(queryStr('resource_id'))
const filterRequestId = ref(queryStr('request_id'))
const filterResult = ref(queryStr('result'))
const filterStart = ref(queryStr('start'))
const filterEnd = ref(queryStr('end'))
const sortDir = ref<'asc' | 'desc'>(queryStr('sort_dir') === 'asc' ? 'asc' : 'desc')
const expandedId = ref<string | null>(null)

// Export
const exportFormat = ref<'csv' | 'jsonl'>('csv')
const exportJob = ref<ApiSchemas['LogExportJob'] | null>(null)

const hasLocalActorFilter = computed(() => isSuperAdmin.value && Boolean(filterActor.value.trim()))

const visibleItems = computed(() => {
  if (!hasLocalActorFilter.value) return items.value
  const needle = filterActor.value.trim().toLowerCase()
  return items.value.filter(
    (it) =>
      (it.actor_user_id ?? '').toLowerCase().includes(needle) ||
      (it.beneficiary_user_id ?? '').toLowerCase().includes(needle),
  )
})

function syncRouteQuery(cursor?: string) {
  const nextQuery: Record<string, string> = {}
  if (filterAction.value.trim()) nextQuery.action = filterAction.value.trim()
  if (isSuperAdmin.value && filterActor.value.trim()) nextQuery.actor = filterActor.value.trim()
  if (filterResourceId.value.trim()) nextQuery.resource_id = filterResourceId.value.trim()
  if (filterRequestId.value.trim()) nextQuery.request_id = filterRequestId.value.trim()
  if (filterResult.value) nextQuery.result = filterResult.value
  if (filterStart.value) nextQuery.start = filterStart.value
  if (filterEnd.value) nextQuery.end = filterEnd.value
  if (sortDir.value !== 'desc') nextQuery.sort_dir = sortDir.value
  if (cursor) nextQuery.cursor = cursor
  void router.replace({ query: nextQuery })
}

function toIsoOrUndefined(localVal: string): string | undefined {
  const trimmed = localVal.trim()
  if (!trimmed) return undefined
  const ms = Date.parse(trimmed)
  return Number.isFinite(ms) ? new Date(ms).toISOString() : undefined
}

async function loadLogs(cursor?: string) {
  loading.value = true
  localError.value = null
  try {
    const res = await consoleApi.listAuditLogs({
      limit: 50,
      cursor,
      sort_by: 'occurred_at',
      sort_dir: sortDir.value,
      action: filterAction.value.trim() || undefined,
      resource_id: filterResourceId.value.trim() || undefined,
      request_id: filterRequestId.value.trim() || undefined,
      result: filterResult.value || undefined,
      start: toIsoOrUndefined(filterStart.value),
      end: toIsoOrUndefined(filterEnd.value),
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
  exporting.value = true
  localError.value = null
  try {
    let job = await consoleApi.createLogExport({
      log_kind: 'audit',
      format: exportFormat.value,
      start: toIsoOrUndefined(filterStart.value) ?? null,
      end: toIsoOrUndefined(filterEnd.value) ?? null,
      filters: {
        ...(filterAction.value.trim() ? { action: filterAction.value.trim() } : {}),
        ...(filterResourceId.value.trim() ? { resource_id: filterResourceId.value.trim() } : {}),
        ...(filterRequestId.value.trim() ? { request_id: filterRequestId.value.trim() } : {}),
        ...(filterResult.value ? { result: filterResult.value } : {}),
      },
    })
    if ((job.status === 'queued' || job.status === 'running') && !job.download_url) {
      job = await consoleApi.getLogExport(job.id)
    }
    exportJob.value = job
    auth.announceStatus('审计日志导出任务已受理', 'polite')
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

watch(filterActor, () => {
  if (isSuperAdmin.value) {
    syncRouteQuery(currentCursor.value)
  }
})

onMounted(() => {
  void loadLogs(currentCursor.value)
})
</script>

<template>
  <section class="cp-page" data-testid="audit-logs-page">
    <PageHeader
      title="操作审计日志"
      :count="visibleItems.length"
      :subtitle="
        isSuperAdmin
          ? '按时间、操作人、动作、资源代次、Request ID 与结果检索全局审计流水（已脱敏）'
          : '仅展示本人操作及本人名下资源的脱敏审计记录'
      "
    >
      <template #badge>
        <span class="cp-badge cp-badge-primary">
          {{ isSuperAdmin ? '全量审计日志' : '个人作用域' }}
        </span>
      </template>
      <template #actions>
        <select v-model="exportFormat" class="cp-input-inline" aria-label="导出格式" data-testid="audit-export-format">
          <option value="csv">CSV</option>
          <option value="jsonl">JSONL</option>
        </select>
        <button
          type="button"
          class="cp-btn cp-btn-primary"
          :disabled="exporting"
          data-testid="audit-export-btn"
          @click="triggerExport"
        >
          <CpIcon name="download" :size="16" />
          <span>{{ exporting ? '导出中…' : '导出日志' }}</span>
        </button>
      </template>
    </PageHeader>

    <ConsoleSubnav :tabs="logTabs" aria-label="日志中心导航" />

    <div v-if="exportJob" class="cp-notice-box cp-notice-success" data-testid="audit-export-result">
      <div class="cp-mobile-card-row" style="align-items: center">
        <span>导出任务 <code>{{ exportJob.id }}</code>（{{ exportJob.format.toUpperCase() }}）状态：<strong>{{ exportJob.status }}</strong></span>
        <a
          v-if="exportJob.download_url"
          class="cp-btn cp-btn-sm cp-btn-primary"
          :href="exportJob.download_url"
          download
          data-testid="audit-export-download-link"
        >
          下载导出文件
        </a>
      </div>
    </div>

    <form class="cp-filter-bar" @submit.prevent="applyFilters">
      <div class="cp-field-group">
        <label for="audit-action">动作 (action)</label>
        <input id="audit-action" v-model="filterAction" type="text" class="cp-input-inline" placeholder="例如 instance.stop" data-testid="audit-filter-action" />
      </div>
      <div v-if="isSuperAdmin" class="cp-field-group">
        <label for="audit-actor">
          操作者 / 受益人 ID
          <span class="cp-badge" style="margin-left: 4px" data-testid="audit-local-filter-badge">本页筛选</span>
        </label>
        <input id="audit-actor" v-model="filterActor" type="text" class="cp-input-inline" placeholder="user_..." data-testid="audit-filter-actor" />
      </div>
      <div class="cp-field-group">
        <label for="audit-resource">资源 ID</label>
        <input id="audit-resource" v-model="filterResourceId" type="text" class="cp-input-inline" placeholder="inst_..." data-testid="audit-filter-resource" />
      </div>
      <div class="cp-field-group">
        <label for="audit-request-id">Request ID</label>
        <input id="audit-request-id" v-model="filterRequestId" type="text" class="cp-input-inline" placeholder="req_..." data-testid="audit-filter-request" />
      </div>
      <div class="cp-field-group">
        <label for="audit-result">结果</label>
        <select id="audit-result" v-model="filterResult" class="cp-input-inline" data-testid="audit-filter-result">
          <option value="">全部</option>
          <option value="succeeded">成功 (succeeded)</option>
          <option value="denied">拒绝 (denied)</option>
          <option value="failed">失败 (failed)</option>
          <option value="unknown">未知 (unknown)</option>
        </select>
      </div>
      <div class="cp-field-group">
        <label for="audit-start">开始时间</label>
        <input id="audit-start" v-model="filterStart" type="datetime-local" class="cp-input-inline" />
      </div>
      <div class="cp-field-group">
        <label for="audit-end">结束时间</label>
        <input id="audit-end" v-model="filterEnd" type="datetime-local" class="cp-input-inline" />
      </div>
      <div class="cp-field-group">
        <label for="audit-sort">排序</label>
        <select id="audit-sort" v-model="sortDir" class="cp-input-inline">
          <option value="desc">最新优先</option>
          <option value="asc">最早优先</option>
        </select>
      </div>
      <button type="submit" class="cp-btn cp-btn-primary" :disabled="loading" data-testid="audit-filter-submit">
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
      title="暂无匹配的审计日志记录"
      description="请调整时间区间、动作或结果筛选条件后重试。"
      data-testid="audit-empty"
    />

    <div v-else class="cp-table-card">
      <div v-if="visibleItems.length === 0" style="padding: 16px">
        <EmptyState
          icon="logs"
          title="本页筛选无匹配记录"
          :description="
            pagination?.has_more
              ? '当前页未命中本页筛选条件，可翻页继续查找或清空操作者筛选。'
              : '当前页未命中操作者筛选条件，请调整或清空筛选条件。'
          "
          data-testid="audit-empty"
        />
      </div>

      <template v-else>
        <div class="cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr>
                <th>发生时间</th>
                <th>动作与入口</th>
                <th>操作者 / 资源代次</th>
                <th>结果</th>
                <th>追踪 ID</th>
                <th>详情</th>
              </tr>
            </thead>
            <tbody>
              <template v-for="row in visibleItems" :key="row.id">
                <tr :data-testid="`audit-row-${row.id}`">
                  <td class="cp-num" :title="formatUtcDateTime(row.occurred_at)">
                    {{ formatDateTime(row.occurred_at, userTimezone) }}
                  </td>
                  <td>
                    <strong>{{ row.action }}</strong>
                    <div class="cp-field-help">{{ row.entrypoint }} · {{ row.source_ip }} · {{ row.duration_ms }}ms</div>
                  </td>
                  <td>
                    <div v-if="row.actor_user_id">操作人：<code class="cp-mono">{{ row.actor_user_id }}</code></div>
                    <div v-if="row.resource_id" class="cp-field-help">
                      {{ row.resource_type }}: <code class="cp-mono">{{ row.resource_id }}</code>
                      <span v-if="row.resource_generation !== null && row.resource_generation !== undefined">
                        (gen {{ row.resource_generation }})
                      </span>
                    </div>
                  </td>
                  <td>
                    <span
                      class="cp-badge"
                      :class="{
                        'cp-badge-success': row.result === 'succeeded',
                        'cp-badge-warning': row.result === 'denied' || row.result === 'unknown',
                        'cp-badge-danger': row.result === 'failed',
                      }"
                    >
                      {{ row.result }}
                    </span>
                  </td>
                  <td>
                    <div class="cp-row-actions">
                      <code class="cp-mono">{{ row.request_id }}</code>
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-ghost"
                        aria-label="复制 Request ID"
                        @click="copyToClipboard(row.request_id)"
                      >
                        <CpIcon name="copy" :size="14" />
                      </button>
                    </div>
                    <div v-if="row.aws_request_id" class="cp-field-help">AWS: <code class="cp-mono">{{ row.aws_request_id }}</code></div>
                  </td>
                  <td>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :aria-expanded="expandedId === row.id"
                      :data-testid="`audit-expand-${row.id}`"
                      @click="expandedId = expandedId === row.id ? null : row.id"
                    >
                      {{ expandedId === row.id ? '收起' : '证据/状态' }}
                    </button>
                  </td>
                </tr>
                <tr v-if="expandedId === row.id" :data-testid="`audit-detail-${row.id}`">
                  <td colspan="6">
                    <pre class="cp-code-box">{{ JSON.stringify({
                      request_id: row.request_id,
                      policy_id: row.policy_id,
                      threshold_evidence: row.threshold_evidence,
                      before_state: row.before_state,
                      after_state: row.after_state,
                    }, null, 2) }}</pre>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards" style="padding: 12px">
          <article v-for="row in visibleItems" :key="`m-${row.id}`" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ row.action }}</strong>
              <span class="cp-badge">{{ row.result }}</span>
            </div>
            <div class="cp-mobile-card-row">
              <span class="cp-num">{{ formatDateTime(row.occurred_at, userTimezone) }}</span>
              <code class="cp-mono">{{ row.request_id }}</code>
            </div>
            <div v-if="row.resource_id" class="cp-field-help">
              {{ row.resource_type }}: {{ row.resource_id }}
            </div>
            <div class="cp-row-actions">
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :aria-expanded="expandedId === row.id"
                :data-testid="`audit-mobile-expand-${row.id}`"
                @click="expandedId = expandedId === row.id ? null : row.id"
              >
                {{ expandedId === row.id ? '收起详情' : '查看证据/状态' }}
              </button>
            </div>
            <pre v-if="expandedId === row.id" class="cp-code-box" style="margin-top: 8px">{{ JSON.stringify({
              request_id: row.request_id,
              policy_id: row.policy_id,
              threshold_evidence: row.threshold_evidence,
              before_state: row.before_state,
              after_state: row.after_state,
            }, null, 2) }}</pre>
          </article>
        </div>
      </template>

      <div class="cp-pagination" style="padding: 12px 16px">
        <span class="cp-field-help cp-num">
          本页 {{ visibleItems.length }}<template v-if="hasLocalActorFilter"> / {{ items.length }}</template> 条记录
          <span v-if="hasLocalActorFilter" class="cp-badge" style="margin-left: 6px">本页筛选</span>
        </span>
        <div class="cp-pagination-pages">
          <button
            type="button"
            class="cp-pagination-btn"
            :disabled="cursorStack.length === 0"
            data-testid="audit-prev-btn"
            @click="prevPage"
          >
            上一页
          </button>
          <span class="cp-pagination-btn is-active" aria-current="page">{{ cursorStack.length + 1 }}</span>
          <button
            type="button"
            class="cp-pagination-btn"
            :disabled="!pagination?.has_more"
            data-testid="audit-next-btn"
            @click="nextPage"
          >
            下一页
          </button>
        </div>
      </div>
    </div>
  </section>
</template>
