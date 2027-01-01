<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import AccessModal from '../components/AccessModal.vue'
import CredentialFormFields, { type CredentialDraft } from '../components/CredentialFormFields.vue'
import { accessApi, acquireConfirmationToken } from '../api'
import '../access.css'
import { canonicalCredentialDigestValue, formatUtcDateTime } from '../helpers'

const router = useRouter()
const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)

const loading = ref(true)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const accounts = ref<ApiSchemas['CloudAccount'][]>([])
const groupFilter = ref('')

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
const credentialDraft = ref<CredentialDraft>({
  kind: 'access_key',
  label: '',
  access_key_id: '',
  secret_access_key: '',
  role_arn: '',
  source_credential_id: '',
  external_id: '',
  session_name: 'cloudpilot-session',
  session_duration_seconds: 3600,
})

const groupOptions = computed(() => {
  const set = new Set<string>()
  for (const a of accounts.value) {
    if (a.group_name) set.add(a.group_name)
  }
  return Array.from(set).sort()
})

const filteredAccounts = computed(() => {
  if (!groupFilter.value) return accounts.value
  return accounts.value.filter((a) => a.group_name === groupFilter.value)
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
  if (state === 'syncing') return { label: '↻ 同步中', cls: 'cp-badge cp-badge-primary' }
  if (state === 'partial_error') return { label: '⚠ 部分区域失败', cls: 'cp-badge cp-badge-warning' }
  if (state === 'error') return { label: '✕ 同步失败', cls: 'cp-badge cp-badge-danger' }
  return { label: '✓ 已同步', cls: 'cp-badge cp-badge-success' }
}

async function loadAccounts() {
  loading.value = true
  localError.value = null
  try {
    const res = await accessApi.listAccounts({ limit: 100 })
    accounts.value = res.items
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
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
  router.push(q ? { path: '/search', query: { q } } : { path: '/search' })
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
    wizardOpen.value = false
    accountForm.alias = ''
    accountForm.group_name = ''
    accountForm.tags_text = ''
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
  void loadAccounts()
})
</script>

<template>
  <section class="cp-access-page" aria-label="云账号管理">
    <header class="cp-access-header">
      <div class="cp-access-title-group">
        <span class="cp-badge cp-badge-primary">云账号与授权 · AWS-01 / AWS-02</span>
        <h1>AWS 云账号管理</h1>
        <p class="cp-access-subtitle">
          {{
            isAdmin
              ? '管理 Access Key / STS AssumeRole 凭据、9 类权限矩阵、区域配额同步与用户使用权分配。'
              : '仅展示您已获授权的云账号别名、允许区域与同步状态（凭据与原始配置仅管理员可见）。'
          }}
        </p>
      </div>
      <div class="cp-access-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="账号列表" />
        <router-link
          v-if="isAdmin"
          to="/accounts/unassigned"
          class="cp-btn cp-btn-sm"
          data-testid="unassigned-resources-link"
        >
          未分配资源认领
        </router-link>
        <DisabledActionHint
          id="add-account-hint"
          :disabled="!isAdmin"
          reason="普通用户与只读用户不可录入或查看共享 AWS 凭据"
        >
          <template #default="{ describedBy }">
            <button
              type="button"
              class="cp-btn cp-btn-sm cp-btn-primary"
              :disabled="!isAdmin"
              :aria-describedby="describedBy"
              data-testid="open-add-account-btn"
              @click="wizardOpen = true"
            >
              + 接入云账号
            </button>
          </template>
        </DisabledActionHint>
      </div>
    </header>

    <ErrorBanner :error="localError" @dismiss="localError = null" />
    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" data-testid="accounts-notice">
      {{ notice }}
    </div>

    <!-- Cross-Object Search Bar Entry + Group Filter -->
    <div class="cp-card cp-form-stack" data-testid="accounts-search-bar">
      <div class="cp-access-header" style="align-items: flex-end;">
        <form class="cp-access-actions" style="flex: 1; min-width: 240px;" @submit.prevent="handleCrossObjectSearch">
          <div class="cp-field-group" style="flex: 1; min-width: 200px;">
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
            class="cp-btn cp-btn-sm cp-btn-primary"
            :disabled="searchBusy"
            data-testid="cross-object-search-btn"
          >
            {{ searchBusy ? '检索中…' : '检索' }}
          </button>
          <button type="button" class="cp-btn cp-btn-sm" @click="openFullSearchPage">
            高级搜索页
          </button>
        </form>

        <div class="cp-field-group" style="min-width: 180px;">
          <label for="acc-group-filter">分组筛选</label>
          <select id="acc-group-filter" v-model="groupFilter" class="cp-select">
            <option value="">全部分组</option>
            <option v-for="g in groupOptions" :key="g" :value="g">{{ g }}</option>
          </select>
        </div>
      </div>

      <div v-if="searchResults !== null" class="cp-notice-box" data-testid="cross-object-search-results">
        <div class="cp-access-header" style="align-items: center; margin-bottom: 6px;">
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

    <div v-if="loading" class="cp-card cp-form-stack" role="status">
      <div class="cp-skeleton-line" style="width: 65%" />
      <div class="cp-skeleton-line" style="width: 85%" />
    </div>

    <div v-else-if="filteredAccounts.length === 0" class="cp-card" data-testid="accounts-empty-state">
      <p style="margin: 0 0 10px;">
        {{ isAdmin ? '尚未接入任何 AWS 云账号。' : '当前暂无已授权的云账号资源，请联系超级管理员分配使用权。' }}
      </p>
      <button v-if="isAdmin" type="button" class="cp-btn cp-btn-primary" @click="wizardOpen = true">
        立即接入首个云账号
      </button>
    </div>

    <div class="cp-form-stack" v-else>
      <div class="cp-card cp-table-wrap">
        <table class="cp-table">
          <thead>
            <tr>
              <th>账号别名</th>
              <th v-if="isAdmin">AWS Account ID</th>
              <th>分组与标签</th>
              <th>同步状态</th>
              <th>最近同步 (UTC)</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="acc in filteredAccounts" :key="acc.id" :data-testid="`account-row-${acc.id}`">
              <td>
                <strong>{{ acc.alias }}</strong>
                <div class="cp-field-help">
                  状态：{{ acc.enabled ? '已启用' : '已停用' }}
                  <span v-if="isAdmin"> · 凭据数：{{ acc.credential_count }}</span>
                </div>
              </td>
              <td v-if="isAdmin"><code>{{ acc.aws_account_id }}</code></td>
              <td>
                <div class="cp-chip-list">
                  <span v-if="acc.group_name" class="cp-badge cp-badge-primary">{{ acc.group_name }}</span>
                  <span v-for="(val, key) in acc.tags || {}" :key="key" class="cp-badge">
                    {{ key }}={{ val }}
                  </span>
                </div>
              </td>
              <td><span :class="syncBadge(acc.sync_state).cls">{{ syncBadge(acc.sync_state).label }}</span></td>
              <td>{{ formatUtcDateTime(acc.last_synced_at) }}</td>
              <td>
                <div class="cp-row-actions">
                  <router-link
                    :to="`/accounts/${acc.id}`"
                    class="cp-btn cp-btn-sm cp-btn-primary"
                    :data-testid="`account-detail-link-${acc.id}`"
                  >
                    {{ isAdmin ? '详情与权限矩阵' : '查看允许区域与配额' }}
                  </router-link>
                  <button
                    v-if="isAdmin"
                    type="button"
                    class="cp-btn cp-btn-sm"
                    :data-testid="`sync-account-btn-${acc.id}`"
                    @click="handleSync(acc)"
                  >
                    手动同步
                  </button>
                  <button
                    v-if="isAdmin"
                    type="button"
                    class="cp-btn cp-btn-sm cp-btn-warning"
                    @click="handleToggleEnabled(acc)"
                  >
                    {{ acc.enabled ? '停用' : '启用' }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="cp-mobile-cards">
        <div v-for="acc in filteredAccounts" :key="`m:${acc.id}`" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong>{{ acc.alias }}</strong>
            <span :class="syncBadge(acc.sync_state).cls">{{ syncBadge(acc.sync_state).label }}</span>
          </div>
          <div v-if="isAdmin" class="cp-field-help">AWS ID: <code>{{ acc.aws_account_id }}</code></div>
          <div class="cp-row-actions">
            <router-link :to="`/accounts/${acc.id}`" class="cp-btn cp-btn-sm cp-btn-primary">
              {{ isAdmin ? '详情与权限' : '区域与配额' }}
            </router-link>
            <button v-if="isAdmin" type="button" class="cp-btn cp-btn-sm" @click="handleSync(acc)">
              同步
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- Add Cloud Account Wizard Modal -->
    <AccessModal :open="wizardOpen" title="接入 AWS Lightsail 云账号" :wide="true" @close="wizardOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleCreateAccount" data-testid="add-account-form">
        <div class="cp-grid-3">
          <div class="cp-field-group">
            <label for="acc-alias">账号别名 *</label>
            <input id="acc-alias" v-model="accountForm.alias" type="text" class="cp-input" placeholder="例如：生产主账号-SG" required />
          </div>
          <div class="cp-field-group">
            <label for="acc-group">分组名称</label>
            <input id="acc-group" v-model="accountForm.group_name" type="text" class="cp-input" placeholder="例如：production" />
          </div>
          <div class="cp-field-group">
            <label for="acc-tags">标签（逗号分隔 key=value）</label>
            <input id="acc-tags" v-model="accountForm.tags_text" type="text" class="cp-input" placeholder="env=prod, team=infra" />
          </div>
        </div>

        <CredentialFormFields v-model="credentialDraft" id-prefix="new-acc" />

        <div class="cp-access-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="wizardOpen = false">取消</button>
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
