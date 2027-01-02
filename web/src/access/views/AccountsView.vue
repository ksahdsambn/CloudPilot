<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import AccessModal from '../components/AccessModal.vue'
import CredentialFormFields, { type CredentialDraft } from '../components/CredentialFormFields.vue'
import { accessApi, acquireConfirmationToken } from '../api'
import '../access.css'
import { canonicalCredentialDigestValue, formatUtcDateTime } from '../helpers'

const router = useRouter()
const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const accounts = ref<ApiSchemas['CloudAccount'][]>([])
const groupFilter = ref('')
const stateFilter = ref<'all' | 'enabled' | 'disabled' | 'attention'>('all')

// Cross-object search bar entry
const searchInput = ref('')
const searchBusy = ref(false)
const searchResults = ref<ApiSchemas['SearchResponse']['results'] | null>(null)

// Add account wizard modal
const wizardOpen = ref(false)
const wizardBusy = ref(false)
const accountForm = reactive({
  alias: '',
  group_name: '',
  tags_text: '',
})
function emptyCredentialDraft(): CredentialDraft {
  return {
    kind: 'access_key',
    label: '',
    access_key_id: '',
    secret_access_key: '',
    role_arn: '',
    source_credential_id: '',
    external_id: '',
    session_name: 'cloudpilot-session',
    session_duration_seconds: 3600,
  }
}
const credentialDraft = ref<CredentialDraft>(emptyCredentialDraft())

const groupOptions = computed(() => {
  const set = new Set<string>()
  for (const a of accounts.value) {
    if (a.group_name) set.add(a.group_name)
  }
  return Array.from(set).sort()
})

const filteredAccounts = computed(() => {
  return accounts.value.filter((a) => {
    if (groupFilter.value && a.group_name !== groupFilter.value) return false
    if (stateFilter.value === 'enabled' && !a.enabled) return false
    if (stateFilter.value === 'disabled' && a.enabled) return false
    if (
      stateFilter.value === 'attention' &&
      a.sync_state !== 'partial_error' &&
      a.sync_state !== 'error'
    ) {
      return false
    }
    return true
  })
})

const canSubmitWizard = computed(() => {
  if (wizardBusy.value || !accountForm.alias.trim()) return false
  const c = credentialDraft.value
  if (c.kind === 'access_key') {
    return c.access_key_id.trim().length > 0 && c.secret_access_key.trim().length > 0
  }
  return (
    c.role_arn.trim().startsWith('arn:aws:iam::') &&
    c.session_duration_seconds >= 900 &&
    c.session_duration_seconds <= 3600
  )
})

function parseTags(raw: string): Record<string, string> | undefined {
  const out: Record<string, string> = {}
  for (const part of raw.split(',')) {
    const trimmed = part.trim()
    if (!trimmed) continue
    const eq = trimmed.indexOf('=')
    if (eq > 0) {
      out[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim()
    }
  }
  return Object.keys(out).length > 0 ? out : undefined
}

function syncBadge(state?: ApiSchemas['CloudAccount']['sync_state']) {
  if (state === 'syncing') {
    return { label: '同步中', dotClass: 'cp-status-dot--success', cls: 'cp-badge cp-badge-primary' }
  }
  if (state === 'partial_error') {
    return { label: '部分区域失败', dotClass: 'cp-status-dot--warning', cls: 'cp-badge cp-badge-warning' }
  }
  if (state === 'error') {
    return { label: '同步失败', dotClass: 'cp-status-dot--danger', cls: 'cp-badge cp-badge-danger' }
  }
  return { label: '已同步', dotClass: 'cp-status-dot--success', cls: 'cp-badge cp-badge-success' }
}

function regionCoverageText(acc: ApiSchemas['CloudAccount']): string {
  if (acc.tags?.regions) return acc.tags.regions
  if (acc.sync_state === 'partial_error') return '部分支持区域存在同步异常（进入详情查看）'
  if (acc.sync_state === 'error') return '区域扫描失败，请核对凭据权限'
  if (acc.sync_state === 'syncing') return '正在拉取 Lightsail 支持区域'
  return isAdmin.value ? '已覆盖可用 Lightsail 区域（进入详情管理）' : '已授权区域与配额请在详情中查看'
}

function closeWizard() {
  wizardOpen.value = false
  accountForm.alias = ''
  accountForm.group_name = ''
  accountForm.tags_text = ''
  credentialDraft.value = emptyCredentialDraft()
}

async function loadAccounts(manual = false) {
  if (manual) refreshing.value = true
  else loading.value = true
  localError.value = null
  try {
    const res = await accessApi.listAccounts({ limit: 100 })
    accounts.value = res.items
    auth.markDataFresh()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
    refreshing.value = false
  }
}

async function handleCrossObjectSearch() {
  const q = searchInput.value.trim()
  if (!q) {
    searchResults.value = null
    return
  }
  searchBusy.value = true
  localError.value = null
  try {
    const res = await accessApi.globalSearch(q, 8)
    searchResults.value = res.results
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    searchBusy.value = false
  }
}

function openFullSearchPage() {
  const q = searchInput.value.trim()
  void router.push(q ? { path: '/search', query: { q } } : { path: '/search' })
}

async function handleCreateAccount() {
  if (!canSubmitWizard.value) return
  wizardBusy.value = true
  localError.value = null
  try {
    const c = credentialDraft.value
    const credential: ApiSchemas['CredentialPayload'] =
      c.kind === 'access_key'
        ? {
            kind: 'access_key',
            label: c.label.trim() || 'AccessKey 凭据',
            access_key_id: c.access_key_id.trim(),
            secret_access_key: c.secret_access_key.trim(),
            session_duration_seconds: 3600,
          }
        : {
            kind: 'assume_role',
            label: c.label.trim() || 'STS AssumeRole 凭据',
            role_arn: c.role_arn.trim(),
            source_credential_id: c.source_credential_id.trim() || null,
            external_id: c.external_id.trim() || null,
            session_name: c.session_name.trim() || 'cloudpilot-session',
            session_duration_seconds: c.session_duration_seconds || 3600,
          }

    const reqBody: ApiSchemas['CreateAccountRequest'] = {
      alias: accountForm.alias.trim(),
      group_name: accountForm.group_name.trim() || null,
      tags: parseTags(accountForm.tags_text),
      credential,
    }

    const token = await acquireConfirmationToken({
      action: 'account.create',
      actionLabel: `接入 AWS 云账号「${reqBody.alias}」`,
      resources: [],
      params: {
        action: 'account.create',
        params: {
          alias: reqBody.alias,
          group_name: reqBody.group_name ?? '',
          tags: reqBody.tags ?? null,
          credential: canonicalCredentialDigestValue(credential),
        },
      },
    })
    if (!token) return
    const created = await accessApi.createAccount(reqBody, token)
    accounts.value = [created, ...accounts.value]
    closeWizard()
    notice.value = `已成功接入云账号「${created.alias}」（AWS Account: ${created.aws_account_id}），正在自动拉取支持区域。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    wizardBusy.value = false
  }
}

async function handleSync(acc: ApiSchemas['CloudAccount']) {
  if (!isAdmin.value) return
  localError.value = null
  try {
    const res = await accessApi.syncAccount(acc.id, { full_reconcile: false })
    notice.value = `已触发账号「${acc.alias}」增量同步（任务 ID: ${res.job_id || 'queued'}）。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function handleToggleEnabled(acc: ApiSchemas['CloudAccount']) {
  if (!isAdmin.value) return
  localError.value = null
  try {
    const updated = await accessApi.updateAccount(acc.id, { enabled: !acc.enabled })
    accounts.value = accounts.value.map((a) => (a.id === updated.id ? updated : a))
    notice.value = `账号「${updated.alias}」已${updated.enabled ? '启用' : '停用'}。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

onMounted(() => {
  void loadAccounts(false)
})

onBeforeUnmount(() => {
  closeWizard()
})
</script>

<template>
  <section class="cp-page" aria-label="云账号管理">
    <PageHeader
      title="云账号"
      :count="filteredAccounts.length"
      :subtitle="
        isAdmin
          ? '管理 Access Key / STS AssumeRole 凭据、9 类 IAM 权限检测矩阵、区域配额同步与用户授权。'
          : '仅展示您已获授权的云账号别名、允许区域与同步状态（凭据与原始配置仅管理员可见）。'
      "
      :show-search-link="true"
      :show-bell-link="true"
    >
      <template #actions>
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          :disabled="refreshing"
          aria-label="刷新云账号列表"
          @click="loadAccounts(true)"
        >
          <CpIcon name="refresh" :size="16" />
          <span>{{ refreshing ? '刷新中…' : '刷新' }}</span>
        </button>

        <router-link
          v-if="isAdmin"
          to="/accounts/unassigned"
          class="cp-btn cp-btn-sm"
          data-testid="unassigned-resources-link"
        >
          <CpIcon name="globe" :size="16" />
          <span>未分配资源认领</span>
        </router-link>

        <DisabledActionHint
          id="add-account-hint"
          :disabled="!isAdmin"
          reason="普通用户与只读用户不可录入或查看共享 AWS 凭据"
        >
          <template #default="{ describedBy }">
            <button
              type="button"
              class="cp-btn cp-btn-primary cp-btn-hero"
              :disabled="!isAdmin"
              :aria-describedby="describedBy"
              data-testid="open-add-account-btn"
              @click="wizardOpen = true"
            >
              <CpIcon name="plus" :size="18" />
              <span>接入云账号</span>
            </button>
          </template>
        </DisabledActionHint>
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" @dismiss="localError = null" />
    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" data-testid="accounts-notice">
      {{ notice }}
    </div>

    <!-- Filter Pills & Cross-Object Search Bar -->
    <div class="cp-form-stack">
      <div class="cp-filter-pills" role="group" aria-label="账号状态筛选">
        <button
          type="button"
          class="cp-filter-pill"
          :class="{ 'is-active': stateFilter === 'all' }"
          :aria-pressed="stateFilter === 'all'"
          @click="stateFilter = 'all'"
        >
          全部
        </button>
        <button
          type="button"
          class="cp-filter-pill"
          :class="{ 'is-active': stateFilter === 'enabled' }"
          :aria-pressed="stateFilter === 'enabled'"
          @click="stateFilter = 'enabled'"
        >
          <span class="cp-status-dot cp-status-dot--success" aria-hidden="true" />
          <span>已启用</span>
        </button>
        <button
          type="button"
          class="cp-filter-pill"
          :class="{ 'is-active': stateFilter === 'disabled' }"
          :aria-pressed="stateFilter === 'disabled'"
          @click="stateFilter = 'disabled'"
        >
          <span class="cp-status-dot cp-status-dot--neutral" aria-hidden="true" />
          <span>已停用</span>
        </button>
        <button
          type="button"
          class="cp-filter-pill"
          :class="{ 'is-active': stateFilter === 'attention' }"
          :aria-pressed="stateFilter === 'attention'"
          @click="stateFilter = 'attention'"
        >
          <span class="cp-status-dot cp-status-dot--warning" aria-hidden="true" />
          <span>同步异常</span>
        </button>
      </div>

      <div class="cp-card cp-form-stack" data-testid="accounts-search-bar">
        <div class="cp-accounts-toolbar">
          <form class="cp-accounts-search-form" @submit.prevent="handleCrossObjectSearch">
            <div class="cp-field-group" style="flex: 1; min-width: 220px;">
              <label for="acc-cross-search">跨对象快速检索（实例 / 授权账号 / DDNS / 任务 / 管理员可搜用户）</label>
              <input
                id="acc-cross-search"
                v-model="searchInput"
                type="search"
                class="cp-input"
                placeholder="输入账号别名、AWS ID、实例名或 IP…"
                data-testid="cross-object-search-input"
              />
            </div>
            <button
              type="submit"
              class="cp-btn cp-btn-primary"
              :disabled="searchBusy"
              data-testid="cross-object-search-btn"
            >
              <CpIcon name="search" :size="16" />
              <span>{{ searchBusy ? '检索中…' : '检索' }}</span>
            </button>
            <button type="button" class="cp-btn" @click="openFullSearchPage">
              高级搜索页
            </button>
          </form>

          <div class="cp-field-group cp-accounts-group-select">
            <label for="acc-group-filter">分组筛选</label>
            <select id="acc-group-filter" v-model="groupFilter" class="cp-select">
              <option value="">全部分组</option>
              <option v-for="g in groupOptions" :key="g" :value="g">{{ g }}</option>
            </select>
          </div>
        </div>

        <div v-if="searchResults !== null" class="cp-notice-box" data-testid="cross-object-search-results">
          <div class="cp-access-header" style="align-items: center; margin-bottom: 8px;">
            <strong>跨对象检索结果（{{ searchResults.length }} 条，受 RLS 范围约束）</strong>
            <button type="button" class="cp-btn cp-btn-sm" @click="searchResults = null">收起</button>
          </div>
          <div v-if="searchResults.length === 0" class="cp-field-help">未找到匹配对象。</div>
          <div v-else class="cp-chip-list">
            <router-link
              v-for="item in searchResults"
              :key="`${item.kind}:${item.id}`"
              :to="item.route"
              class="cp-btn cp-btn-sm"
              :data-testid="`search-hit-${item.kind}-${item.id}`"
            >
              <span class="cp-badge">{{ item.kind }}</span>
              <span>{{ item.title }}</span>
              <span v-if="item.subtitle" class="cp-field-help">· {{ item.subtitle }}</span>
            </router-link>
          </div>
        </div>
      </div>
    </div>

    <!-- Loading Skeleton Grid -->
    <div v-if="loading" class="cp-skeleton-grid" role="status" aria-label="正在加载云账号列表">
      <div v-for="idx in 3" :key="idx" class="cp-skeleton-card">
        <div class="cp-skeleton-line" style="width: 55%" />
        <div class="cp-skeleton-line" style="width: 80%" />
        <div class="cp-skeleton-line" style="width: 40%" />
      </div>
    </div>

    <!-- Empty State -->
    <EmptyState
      v-else-if="filteredAccounts.length === 0"
      icon="accounts"
      :title="accounts.length === 0 ? '暂无云账号' : '当前筛选下无匹配账号'"
      :description="
        accounts.length === 0
          ? isAdmin
            ? '尚未接入任何 AWS 云账号，接入后可同步区域与配置用户使用权。'
            : '当前暂无已授权的云账号资源，请联系超级管理员分配使用权。'
          : '请尝试切换分组或同步状态筛选条件。'
      "
      data-testid="accounts-empty-state"
    >
      <template #actions>
        <button
          v-if="accounts.length === 0 && isAdmin"
          type="button"
          class="cp-btn cp-btn-primary"
          @click="wizardOpen = true"
        >
          立即接入首个云账号
        </button>
        <button
          v-else-if="accounts.length > 0"
          type="button"
          class="cp-btn"
          @click="groupFilter = ''; stateFilter = 'all'"
        >
          清除筛选条件
        </button>
      </template>
    </EmptyState>

    <!-- Account Card Grid -->
    <div v-else class="cp-grid-cards" data-testid="accounts-card-grid">
      <article
        v-for="acc in filteredAccounts"
        :key="acc.id"
        class="cp-card cp-card-interactive cp-account-card"
        :data-testid="`account-card-${acc.id}`"
      >
        <div class="cp-account-card-head">
          <div class="cp-account-identity">
            <span class="cp-account-icon-box" aria-hidden="true">
              <CpIcon name="accounts" :size="20" />
            </span>
            <div class="cp-account-title-wrap">
              <router-link :to="`/accounts/${acc.id}`" class="cp-account-alias">
                {{ acc.alias }}
              </router-link>
              <div class="cp-account-meta-line">
                <span :class="acc.enabled ? 'cp-text-success' : 'cp-text-muted'">
                  {{ acc.enabled ? '已启用' : '已停用' }}
                </span>
                <span v-if="isAdmin" class="cp-mono cp-num">
                  · AWS {{ acc.aws_account_id }}
                </span>
              </div>
            </div>
          </div>

          <span :class="syncBadge(acc.sync_state).cls" :data-testid="`account-sync-badge-${acc.id}`">
            <span class="cp-status-dot" :class="syncBadge(acc.sync_state).dotClass" aria-hidden="true" />
            <span>{{ syncBadge(acc.sync_state).label }}</span>
          </span>
        </div>

        <div class="cp-account-info-band">
          <div class="cp-account-info-row">
            <span class="cp-text-muted">区域覆盖</span>
            <span class="cp-account-info-val">{{ regionCoverageText(acc) }}</span>
          </div>
          <div class="cp-account-info-row">
            <span class="cp-text-muted">最近同步</span>
            <span class="cp-num">{{ formatUtcDateTime(acc.last_synced_at) }}</span>
          </div>
          <div v-if="isAdmin" class="cp-account-info-row">
            <span class="cp-text-muted">绑定凭据</span>
            <span class="cp-num">{{ acc.credential_count }} 个</span>
          </div>
        </div>

        <div v-if="acc.group_name || (acc.tags && Object.keys(acc.tags).length > 0)" class="cp-chip-list">
          <span v-if="acc.group_name" class="cp-badge cp-badge-primary">{{ acc.group_name }}</span>
          <span v-for="(val, key) in acc.tags || {}" :key="key" class="cp-badge">
            {{ key }}={{ val }}
          </span>
        </div>

        <footer class="cp-account-card-footer">
          <router-link
            :to="`/accounts/${acc.id}`"
            class="cp-btn cp-btn-sm cp-btn-primary"
            :data-testid="`account-detail-link-${acc.id}`"
          >
            {{ isAdmin ? '详情与权限矩阵' : '允许区域与配额' }}
          </router-link>

          <div v-if="isAdmin" class="cp-row-actions">
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :data-testid="`sync-account-btn-${acc.id}`"
              @click="handleSync(acc)"
            >
              手动同步
            </button>
            <button
              type="button"
              class="cp-btn cp-btn-sm cp-btn-warning"
              :data-testid="`toggle-account-btn-${acc.id}`"
              @click="handleToggleEnabled(acc)"
            >
              {{ acc.enabled ? '停用' : '启用' }}
            </button>
          </div>
        </footer>
      </article>
    </div>

    <!-- Add Cloud Account Wizard Modal -->
    <AccessModal :open="wizardOpen" title="接入 AWS Lightsail 云账号" :wide="true" @close="closeWizard">
      <form class="cp-form-stack" data-testid="add-account-form" @submit.prevent="handleCreateAccount">
        <div class="cp-grid-3">
          <div class="cp-field-group">
            <label for="acc-alias">账号别名 *</label>
            <input
              id="acc-alias"
              v-model="accountForm.alias"
              type="text"
              class="cp-input"
              placeholder="例如：生产主账号-SG"
              required
            />
          </div>
          <div class="cp-field-group">
            <label for="acc-group">分组名称</label>
            <input
              id="acc-group"
              v-model="accountForm.group_name"
              type="text"
              class="cp-input"
              placeholder="例如：production"
            />
          </div>
          <div class="cp-field-group">
            <label for="acc-tags">标签（逗号分隔 key=value）</label>
            <input
              id="acc-tags"
              v-model="accountForm.tags_text"
              type="text"
              class="cp-input"
              placeholder="env=prod, team=infra"
            />
          </div>
        </div>

        <CredentialFormFields v-model="credentialDraft" id-prefix="new-acc" />

        <div class="cp-access-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="closeWizard">取消</button>
          <button
            type="submit"
            class="cp-btn cp-btn-primary"
            :disabled="!canSubmitWizard"
            data-testid="submit-add-account-btn"
          >
            {{ wizardBusy ? '验证并保存中…' : '核验 GetCallerIdentity 并接入' }}
          </button>
        </div>
      </form>
    </AccessModal>
  </section>
</template>

<style scoped>
.cp-accounts-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 16px;
}

.cp-accounts-search-form {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 10px;
  flex: 1;
  min-width: 260px;
}

.cp-accounts-group-select {
  min-width: 180px;
}

.cp-account-card {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 20px;
}

.cp-account-card-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.cp-account-identity {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  min-width: 0;
}

.cp-account-icon-box {
  width: 40px;
  height: 40px;
  border-radius: 12px;
  background: var(--cp-primary-bg);
  color: var(--cp-primary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.cp-account-title-wrap {
  min-width: 0;
}

.cp-account-alias {
  display: block;
  font-size: 18px;
  line-height: 24px;
  font-weight: 700;
  color: var(--cp-text);
  text-decoration: none;
  overflow-wrap: anywhere;
}

.cp-account-alias:hover {
  color: var(--cp-primary);
}

.cp-account-meta-line {
  margin-top: 2px;
  font-size: 13px;
  color: var(--cp-text-muted);
}

.cp-text-success {
  color: var(--cp-success);
  font-weight: 600;
}

.cp-account-info-band {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px 14px;
  border-radius: var(--cp-radius-sm);
  background: var(--cp-surface-muted);
}

.cp-account-info-row {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 10px;
  font-size: 13px;
}

.cp-account-info-val {
  text-align: right;
  color: var(--cp-text-secondary);
}

.cp-account-card-footer {
  margin-top: auto;
  padding-top: 12px;
  border-top: 1px solid var(--cp-border);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
</style>
