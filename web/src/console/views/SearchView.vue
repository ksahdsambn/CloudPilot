<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import { consoleApi } from '../api'
import '../console.css'
import { splitHighlightSegments } from '../helpers'

type SearchKind = ApiSchemas['SearchResponse']['results'][number]['kind']

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)

const searchInputEl = ref<HTMLInputElement | null>(null)
const resultsContainerEl = ref<HTMLElement | null>(null)
const queryText = ref(typeof route.query.q === 'string' ? route.query.q : '')
const activeType = ref<'all' | SearchKind>('all')
const loading = ref(false)
const hasSearched = ref(false)
const localError = ref<ApiError | null>(null)
const response = ref<ApiSchemas['SearchResponse'] | null>(null)

let activeSearchSeq = 0
let isUnmounted = false

const KIND_ORDER: readonly SearchKind[] = [
  'instance',
  'account',
  'dns_binding',
  'job',
  'user',
]

const KIND_LABELS: Record<SearchKind, string> = {
  instance: '实例',
  account: '云账号',
  dns_binding: 'DDNS 绑定',
  job: '任务',
  user: '用户',
}

const availableFilters = computed<Array<{ key: 'all' | SearchKind; label: string }>>(() => {
  const base: Array<{ key: 'all' | SearchKind; label: string }> = [
    { key: 'all', label: '全部' },
    { key: 'instance', label: '实例' },
    { key: 'account', label: '云账号' },
    { key: 'dns_binding', label: 'DDNS 绑定' },
    { key: 'job', label: '任务' },
  ]
  if (isSuperAdmin.value) {
    base.push({ key: 'user', label: '用户' })
  }
  return base
})

const roleFilteredResults = computed(() => {
  const items = response.value?.results ?? []
  return isSuperAdmin.value ? items : items.filter((item) => item.kind !== 'user')
})

const visibleResults = computed(() => {
  if (activeType.value === 'all') return roleFilteredResults.value
  return roleFilteredResults.value.filter((item) => item.kind === activeType.value)
})

const groupedResults = computed(() => {
  const groups: Array<{
    kind: SearchKind
    label: string
    items: ApiSchemas['SearchResponse']['results']
  }> = []
  for (const kind of KIND_ORDER) {
    if (kind === 'user' && !isSuperAdmin.value) continue
    if (activeType.value !== 'all' && activeType.value !== kind) continue
    const items = visibleResults.value.filter((item) => item.kind === kind)
    if (items.length > 0) {
      groups.push({ kind, label: KIND_LABELS[kind], items })
    }
  }
  return groups
})

const countsByKind = computed(() => {
  const map: Record<string, number> = { all: roleFilteredResults.value.length }
  for (const item of roleFilteredResults.value) {
    map[item.kind] = (map[item.kind] ?? 0) + 1
  }
  return map
})

async function runSearch(rawQuery?: string) {
  const q = (rawQuery ?? queryText.value).trim()
  const seq = ++activeSearchSeq
  localError.value = null
  if (!q) {
    response.value = null
    hasSearched.value = false
    loading.value = false
    return
  }
  loading.value = true
  try {
    const res = await consoleApi.globalSearch(q, 50)
    if (isUnmounted || seq !== activeSearchSeq) return
    response.value = res
    hasSearched.value = true
    auth.announceStatus(`搜索完成，共找到 ${visibleResults.value.length} 条结果`, 'polite')
  } catch (err) {
    if (isUnmounted || seq !== activeSearchSeq) return
    if (err instanceof ApiError) localError.value = err
  } finally {
    if (!isUnmounted && seq === activeSearchSeq) {
      loading.value = false
    }
  }
}

function submitSearch() {
  const q = queryText.value.trim()
  const currentRouteQ = typeof route.query.q === 'string' ? route.query.q.trim() : ''
  if (currentRouteQ !== q) {
    void router.replace(q ? { path: '/search', query: { q } } : { path: '/search' })
    return
  }
  void runSearch(q)
}

function handleResultListKeydown(event: KeyboardEvent) {
  if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
  const container = resultsContainerEl.value
  if (!container) return
  const links = Array.from(container.querySelectorAll<HTMLElement>('[data-search-nav="true"]'))
  if (links.length === 0) return
  const currentIdx = links.indexOf(document.activeElement as HTMLElement)
  event.preventDefault()
  if (event.key === 'ArrowDown') {
    const next = currentIdx < 0 || currentIdx >= links.length - 1 ? 0 : currentIdx + 1
    links[next]?.focus()
  } else {
    const prev = currentIdx <= 0 ? links.length - 1 : currentIdx - 1
    links[prev]?.focus()
  }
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
  void nextTick(() => {
    searchInputEl.value?.focus()
  })
  if (queryText.value.trim()) {
    void runSearch(queryText.value)
  }
})

onBeforeUnmount(() => {
  isUnmounted = true
  activeSearchSeq++
  window.removeEventListener('keydown', handleGlobalShortcut)
})
</script>

<template>
  <section class="cp-page" data-testid="search-page">
    <PageHeader
      title="全局搜索"
      :count="hasSearched ? visibleResults.length : null"
      :subtitle="
        isSuperAdmin
          ? '按快捷键 / 或 Cmd/Ctrl + K 快速聚焦，跨实例、云账号、DDNS 绑定、任务与用户检索'
          : '按快捷键 / 或 Cmd/Ctrl + K 快速聚焦，检索个人授权范围内的实例、云账号、DDNS 绑定与任务'
      "
      back-to="/overview"
      back-label="总览"
      breadcrumb="全局搜索"
    />

    <form class="cp-card cp-form-stack" role="search" data-testid="search-form" @submit.prevent="submitSearch">
      <div class="cp-row-actions" style="align-items: stretch">
        <label for="cp-console-search-input" class="sr-only">搜索关键字</label>
        <div class="cp-search-input-wrap">
          <CpIcon name="search" :size="18" class="cp-search-input-icon" />
          <input
            id="cp-console-search-input"
            ref="searchInputEl"
            v-model="queryText"
            type="search"
            class="cp-input cp-search-input-field"
            maxlength="128"
            placeholder="输入实例名称、IP、账号别名、域名或任务 ID…"
            data-testid="search-input"
            @keydown.down.prevent="handleResultListKeydown"
          />
        </div>
        <button
          type="submit"
          class="cp-btn cp-btn-primary"
          :disabled="loading || !queryText.trim()"
          data-testid="search-submit-btn"
        >
          {{ loading ? '搜索中…' : '立即搜索' }}
        </button>
      </div>

      <div class="cp-filter-pills" role="tablist" aria-label="对象类型过滤">
        <button
          v-for="f in availableFilters"
          :key="f.key"
          type="button"
          class="cp-filter-pill cp-search-pill"
          :class="{ 'is-active': activeType === f.key }"
          role="tab"
          :aria-selected="activeType === f.key"
          :data-testid="`search-filter-${f.key}`"
          @click="activeType = f.key"
        >
          <span>{{ f.label }}</span>
          <span v-if="response" class="cp-badge cp-num">{{ countsByKind[f.key] ?? 0 }}</span>
        </button>
      </div>
    </form>

    <ErrorBanner
      :error="localError"
      :allow-retry="true"
      @retry="runSearch()"
      @dismiss="localError = null"
    />

    <div v-if="loading" class="cp-form-stack" aria-busy="true">
      <div v-for="n in 3" :key="n" class="cp-skeleton-row" />
    </div>

    <EmptyState
      v-else-if="!hasSearched"
      icon="search"
      title="输入关键字开始检索"
      description="输入至少 1 个字符后按回车或点击「立即搜索」，即可在授权范围内跨对象定位资源；按上下方向键可在结果间跳转。"
      data-testid="search-idle"
    />

    <EmptyState
      v-else-if="visibleResults.length === 0"
      icon="search"
      :title="`未找到与「${response?.query ?? queryText}」匹配的${activeType === 'all' ? '对象' : KIND_LABELS[activeType]}`"
      :description="
        isSuperAdmin
          ? '请尝试缩短关键字、切换分类筛选，或前往云账号页面触发资源同步。'
          : '仅检索当前账号授权范围内的资源，请确认关键字或联系管理员检查账号授权。'
      "
      data-testid="search-empty"
    >
      <template #actions>
        <button v-if="activeType !== 'all'" type="button" class="cp-btn" @click="activeType = 'all'">
          查看全部分类
        </button>
        <RouterLink to="/instances" class="cp-btn">浏览服务器列表</RouterLink>
      </template>
    </EmptyState>

    <div
      v-else
      ref="resultsContainerEl"
      class="cp-form-stack"
      data-testid="search-results-list"
      @keydown="handleResultListKeydown"
    >
      <section
        v-for="group in groupedResults"
        :key="group.kind"
        class="cp-form-stack"
        :aria-label="group.label"
      >
        <div class="cp-search-group-head">
          <h2 class="cp-search-group-title">{{ group.label }}</h2>
          <span class="cp-badge cp-num">{{ group.items.length }}</span>
        </div>

        <article
          v-for="item in group.items"
          :key="`${item.kind}-${item.id}`"
          class="cp-card-compact cp-card-interactive"
          :data-testid="`search-result-${item.id}`"
        >
          <div class="cp-search-result-row">
            <div class="cp-search-result-main">
              <div class="cp-row-actions" style="margin-bottom: 4px">
                <span class="cp-badge cp-badge-primary">{{ KIND_LABELS[item.kind] ?? item.kind }}</span>
                <code class="cp-mono" style="font-size: 12px">{{ item.id }}</code>
              </div>
              <h3 class="cp-search-result-title">
                <RouterLink
                  :to="item.route"
                  class="cp-search-result-link"
                  data-search-nav="true"
                >
                  <template
                    v-for="(seg, idx) in splitHighlightSegments(item.title, response?.query ?? queryText)"
                    :key="idx"
                  >
                    <mark v-if="seg.match" class="cp-search-highlight">{{ seg.text }}</mark>
                    <span v-else>{{ seg.text }}</span>
                  </template>
                </RouterLink>
              </h3>
              <p v-if="item.subtitle" class="cp-field-help" style="margin-top: 4px">
                <template
                  v-for="(seg, idx) in splitHighlightSegments(item.subtitle, response?.query ?? queryText)"
                  :key="idx"
                >
                  <mark v-if="seg.match" class="cp-search-highlight">{{ seg.text }}</mark>
                  <span v-else>{{ seg.text }}</span>
                </template>
              </p>
            </div>
            <RouterLink
              class="cp-btn cp-btn-sm"
              :to="item.route"
              :data-testid="`search-link-${item.id}`"
            >
              <span>打开详情</span>
              <CpIcon name="arrow-up-right" :size="15" />
            </RouterLink>
          </div>
        </article>
      </section>
    </div>
  </section>
</template>

<style scoped>
.cp-search-input-wrap {
  position: relative;
  flex: 1;
  min-width: 220px;
}

.cp-search-input-icon {
  position: absolute;
  left: 14px;
  top: 50%;
  transform: translateY(-50%);
  color: var(--cp-text-muted);
  pointer-events: none;
}

.cp-search-input-field {
  padding-left: 42px;
}

.cp-search-pill {
  height: 38px;
  padding: 0 14px;
  font-size: 14px;
}

.cp-search-group-head {
  display: flex;
  align-items: center;
  gap: 8px;
}

.cp-search-group-title {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  color: var(--cp-text-secondary);
}

.cp-search-result-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.cp-search-result-main {
  min-width: 0;
  flex: 1;
}

.cp-search-result-title {
  margin: 0;
  font-size: 16px;
  line-height: 24px;
  font-weight: 700;
}

.cp-search-result-link {
  color: var(--cp-primary);
  text-decoration: none;
}

.cp-search-result-link:hover {
  text-decoration: underline;
}
</style>
