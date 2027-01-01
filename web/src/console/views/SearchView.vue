<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { consoleApi } from '../api'
import '../console.css'
import { splitHighlightSegments } from '../helpers'

type SearchKind = ApiSchemas['SearchResponse']['results'][number]['kind']

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)

const searchInputEl = ref<HTMLInputElement | null>(null)
const queryText = ref(typeof route.query.q === 'string' ? route.query.q : '')
const activeType = ref<'all' | SearchKind>('all')
const loading = ref(false)
const hasSearched = ref(false)
const localError = ref<ApiError | null>(null)
const response = ref<ApiSchemas['SearchResponse'] | null>(null)

const KIND_LABELS: Record<SearchKind, string> = {
  instance: '服务器实例',
  account: '云账号',
  dns_binding: 'DDNS 绑定',
  job: '持久化任务',
  user: '用户',
}

const availableFilters = computed<Array<{ key: 'all' | SearchKind; label: string }>>(() => {
  const base: Array<{ key: 'all' | SearchKind; label: string }> = [
    { key: 'all', label: '全部' },
    { key: 'instance', label: '服务器实例' },
    { key: 'account', label: '云账号' },
    { key: 'dns_binding', label: 'DDNS 绑定' },
    { key: 'job', label: '持久化任务' },
  ]
  if (isSuperAdmin.value) {
    base.push({ key: 'user', label: '用户' })
  }
  return base
})

const visibleResults = computed(() => {
  const items = response.value?.results ?? []
  const roleFiltered = isSuperAdmin.value ? items : items.filter((item) => item.kind !== 'user')
  if (activeType.value === 'all') return roleFiltered
  return roleFiltered.filter((item) => item.kind === activeType.value)
})

const countsByKind = computed(() => {
  const items = response.value?.results ?? []
  const roleFiltered = isSuperAdmin.value ? items : items.filter((item) => item.kind !== 'user')
  const map: Record<string, number> = { all: roleFiltered.length }
  for (const item of roleFiltered) {
    map[item.kind] = (map[item.kind] ?? 0) + 1
  }
  return map
})

async function runSearch(rawQuery?: string) {
  const q = (rawQuery ?? queryText.value).trim()
  localError.value = null
  if (!q) {
    response.value = null
    hasSearched.value = false
    return
  }
  loading.value = true
  try {
    response.value = await consoleApi.globalSearch(q, 50)
    hasSearched.value = true
    auth.announceStatus(`搜索完成，共找到 ${visibleResults.value.length} 条结果`, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

function submitSearch() {
  const q = queryText.value.trim()
  if (route.query.q !== q) {
    void router.replace(q ? { path: '/search', query: { q } } : { path: '/search' })
  }
  void runSearch(q)
}

function handleGlobalShortcut(event: KeyboardEvent) {
  const isCmdOrCtrlK = (event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k'
  if (isCmdOrCtrlK) {
    event.preventDefault()
    searchInputEl.value?.focus()
    searchInputEl.value?.select()
    return
  }
  if (event.key === '/' && !event.metaKey && !event.ctrlKey && !event.altKey) {
    const tag = (event.target as HTMLElement | null)?.tagName
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return
    event.preventDefault()
    searchInputEl.value?.focus()
  }
}

watch(
  () => route.query.q,
  (nextQ) => {
    const val = typeof nextQ === 'string' ? nextQ : ''
    if (val !== queryText.value) {
      queryText.value = val
    }
    if (val.trim()) {
      void runSearch(val)
    } else {
      response.value = null
      hasSearched.value = false
    }
  },
)

onMounted(() => {
  window.addEventListener('keydown', handleGlobalShortcut)
  if (queryText.value.trim()) {
    void runSearch(queryText.value)
  }
})

onBeforeUnmount(() => {
  window.removeEventListener('keydown', handleGlobalShortcut)
})
</script>

<template>
  <section class="cp-console-page" data-testid="search-page">
    <header class="cp-console-header">
      <div class="cp-console-title-group">
        <span class="cp-badge cp-badge-primary">
          {{ isSuperAdmin ? '全局范围检索' : '个人授权范围检索' }}
        </span>
        <h1>全局跨对象搜索</h1>
        <p class="cp-console-subtitle">
          按快捷键 <kbd>/</kbd> 或 <kbd>Cmd/Ctrl + K</kbd> 快速聚焦搜索框，检索实例、云账号、DDNS 绑定与任务
          <template v-if="isSuperAdmin">（含管理员用户检索）</template>。
        </p>
      </div>
    </header>

    <form class="cp-card cp-form-stack" role="search" data-testid="search-form" @submit.prevent="submitSearch">
      <div class="cp-row-actions" style="align-items: stretch">
        <label for="cp-console-search-input" class="sr-only">搜索关键字</label>
        <input
          id="cp-console-search-input"
          ref="searchInputEl"
          v-model="queryText"
          type="search"
          class="cp-input-inline"
          style="flex: 1; min-width: 220px"
          maxlength="128"
          placeholder="输入实例名称、IP、账号别名、域名或任务 ID…"
          data-testid="search-input"
        />
        <button type="submit" class="cp-btn cp-btn-primary" :disabled="loading || !queryText.trim()" data-testid="search-submit-btn">
          {{ loading ? '搜索中…' : '立即搜索' }}
        </button>
      </div>

      <div class="cp-tabs" role="tablist" aria-label="对象类型过滤" style="border-bottom: 0; padding-bottom: 0">
        <button
          v-for="f in availableFilters"
          :key="f.key"
          type="button"
          class="cp-tab-btn"
          :class="{ active: activeType === f.key }"
          role="tab"
          :aria-selected="activeType === f.key"
          :data-testid="`search-filter-${f.key}`"
          @click="activeType = f.key"
        >
          <span>{{ f.label }}</span>
          <span v-if="response" class="cp-badge">{{ countsByKind[f.key] ?? 0 }}</span>
        </button>
      </div>
    </form>

    <ErrorBanner
      :error="localError"
      :allow-retry="true"
      @retry="runSearch()"
      @dismiss="localError = null"
    />

    <div v-if="loading" class="cp-card" aria-busy="true">正在执行跨对象检索…</div>

    <div v-else-if="!hasSearched" class="cp-empty-state" data-testid="search-idle">
      输入至少 1 个字符后按回车或点击「立即搜索」开始检索。
    </div>

    <div v-else-if="visibleResults.length === 0" class="cp-empty-state" data-testid="search-empty">
      未找到与「{{ response?.query ?? queryText }}」匹配的{{ activeType === 'all' ? '对象' : KIND_LABELS[activeType] }}。
    </div>

    <div v-else class="cp-form-stack" data-testid="search-results-list">
      <article
        v-for="item in visibleResults"
        :key="`${item.kind}-${item.id}`"
        class="cp-card"
        :data-testid="`search-result-${item.id}`"
      >
        <div class="cp-console-header">
          <div>
            <div class="cp-row-actions" style="margin-bottom: 4px">
              <span class="cp-badge cp-badge-primary">{{ KIND_LABELS[item.kind] ?? item.kind }}</span>
              <code style="font-size: 12px">{{ item.id }}</code>
            </div>
            <h2 style="margin: 0; font-size: 16px">
              <router-link :to="item.route" style="color: var(--cp-primary); text-decoration: none">
                <template v-for="(seg, idx) in splitHighlightSegments(item.title, response?.query ?? queryText)" :key="idx">
                  <mark v-if="seg.match" class="cp-search-highlight">{{ seg.text }}</mark>
                  <span v-else>{{ seg.text }}</span>
                </template>
              </router-link>
            </h2>
            <p v-if="item.subtitle" class="cp-console-subtitle">
              <template v-for="(seg, idx) in splitHighlightSegments(item.subtitle, response?.query ?? queryText)" :key="idx">
                <mark v-if="seg.match" class="cp-search-highlight">{{ seg.text }}</mark>
                <span v-else>{{ seg.text }}</span>
              </template>
            </p>
          </div>
          <router-link
            class="cp-btn cp-btn-sm"
            :to="item.route"
            :data-testid="`search-link-${item.id}`"
          >
            打开详情
          </router-link>
        </div>
      </article>
    </div>
  </section>
</template>
