<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { announceStatus, markDataFresh, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import DnsNavTabs from '../components/DnsNavTabs.vue'
import IntegrationsModal from '../components/IntegrationsModal.vue'
import { acquireConfirmationToken, integrationsApi } from '../api'
import '../integrations.css'
import {
  DNS_PROVIDER_KINDS,
  DNS_PROVIDER_META,
  formatUtcDateTime,
  maskSecretDisplay,
  type DnsProviderKind,
} from '../helpers'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
let loadSeq = 0

const providers = ref<ApiSchemas['DnsProvider'][]>([])
const kindFilter = ref<'' | DnsProviderKind>('')
const testingId = ref<string | null>(null)
const testResults = ref<Record<string, { ok: boolean; error?: string | null; testedAt: string }>>({})

// Create / Edit modal state
const modalOpen = ref(false)
const modalMode = ref<'create' | 'edit'>('create')
const editingProvider = ref<ApiSchemas['DnsProvider'] | null>(null)
const modalBusy = ref(false)
const formError = ref('')

const form = reactive({
  name: '',
  kind: 'cloudflare' as DnsProviderKind,
  endpoint_url: '',
  enabled: true,
})
const credentialInputs = reactive<Record<string, string>>({})

// Delete modal state
const deleteTarget = ref<ApiSchemas['DnsProvider'] | null>(null)
const deleteBusy = ref(false)

const currentMeta = computed(() => DNS_PROVIDER_META[form.kind])

const baseProviders = computed(() =>
  isAdmin.value ? providers.value : providers.value.filter((p) => p.enabled),
)

const visibleProviders = computed(() => {
  if (!kindFilter.value) return baseProviders.value
  return baseProviders.value.filter((p) => p.kind === kindFilter.value)
})

const kindCounts = computed(() => {
  const counts: Record<DnsProviderKind, number> = {
    cloudflare: 0,
    route53: 0,
    alidns: 0,
    dnspod: 0,
    custom_webhook: 0,
  }
  for (const p of baseProviders.value) {
    if (p.kind in counts) {
      counts[p.kind] += 1
    }
  }
  return counts
})

function resetCredentialInputs(kind: DnsProviderKind) {
  for (const key of Object.keys(credentialInputs)) {
    delete credentialInputs[key]
  }
  for (const field of DNS_PROVIDER_META[kind].fields) {
    // Never pre-fill secret values in plain text
    credentialInputs[field.key] = field.secret ? '' : field.defaultValue ?? ''
  }
}

function handleKindChange(kind: DnsProviderKind) {
  form.kind = kind
  if (!DNS_PROVIDER_META[kind].supportsEndpointUrl) {
    form.endpoint_url = ''
  }
  resetCredentialInputs(kind)
}

function openCreateModal(initialKind: DnsProviderKind = 'cloudflare') {
  if (!isAdmin.value) return
  modalMode.value = 'create'
  editingProvider.value = null
  form.name = ''
  form.kind = initialKind
  form.endpoint_url = ''
  form.enabled = true
  formError.value = ''
  resetCredentialInputs(initialKind)
  modalOpen.value = true
}

function openEditModal(provider: ApiSchemas['DnsProvider']) {
  if (!isAdmin.value) return
  modalMode.value = 'edit'
  editingProvider.value = provider
  form.name = provider.name
  form.kind = provider.kind
  form.endpoint_url = provider.endpoint_url ?? ''
  form.enabled = provider.enabled
  formError.value = ''
  // Strictly keep all secret fields empty on edit (never display stored tokens/passwords)
  resetCredentialInputs(provider.kind)
  modalOpen.value = true
}

function closeProviderModal() {
  modalOpen.value = false
  editingProvider.value = null
  formError.value = ''
  form.endpoint_url = ''
  resetCredentialInputs(form.kind)
}

async function loadProviders(isRefresh = false) {
  const seq = ++loadSeq
  if (isRefresh && providers.value.length > 0) {
    refreshing.value = true
  } else {
    loading.value = true
  }
  localError.value = null
  try {
    const res = await integrationsApi.listDnsProviders({ limit: 100, sort_by: 'name', sort_dir: 'asc' })
    if (seq !== loadSeq) return
    providers.value = res.items
    markDataFresh()
  } catch (err) {
    if (seq !== loadSeq) return
    if (err instanceof ApiError) localError.value = err
  } finally {
    if (seq === loadSeq) {
      loading.value = false
      refreshing.value = false
    }
  }
}

async function handleSaveProvider() {
  if (!isAdmin.value || modalBusy.value) return
  formError.value = ''
  const name = form.name.trim()
  if (!name) {
    formError.value = '请填写服务商名称'
    return
  }

  const meta = DNS_PROVIDER_META[form.kind]
  if (meta.supportsEndpointUrl && modalMode.value === 'create' && !form.endpoint_url.trim()) {
    formError.value = '请填写自定义 DNS Webhook 的 HTTPS 端点地址'
    return
  }

  const credentials: Record<string, string> = {}
  for (const field of meta.fields) {
    const val = (credentialInputs[field.key] ?? '').trim()
    if (modalMode.value === 'create' && field.requiredOnCreate && !val) {
      formError.value = `请填写必填凭据字段：${field.label}`
      return
    }
    if (val) {
      credentials[field.key] = val
    }
  }

  const payload: ApiSchemas['CreateDnsProviderRequest'] = {
    name,
    kind: form.kind,
    endpoint_url: meta.supportsEndpointUrl ? form.endpoint_url.trim() || null : null,
    credentials,
    enabled: form.enabled,
  }

  modalBusy.value = true
  localError.value = null
  try {
    const isEdit = modalMode.value === 'edit' && editingProvider.value !== null
    const action = isEdit ? 'dns.provider.update' : 'dns.provider.create'
    const token = await acquireConfirmationToken({
      action,
      actionLabel: isEdit ? `更新 DNS 服务商「${name}」` : `新增 DNS 服务商「${name}」`,
      resources: [],
      params: {
        action,
        provider_id: editingProvider.value?.id ?? null,
        name: payload.name,
        kind: payload.kind,
        endpoint_url: payload.endpoint_url,
        enabled: payload.enabled,
        credential_keys: Object.keys(credentials).sort(),
      },
    })
    if (!token) return

    if (isEdit && editingProvider.value) {
      const updated = await integrationsApi.updateDnsProvider(editingProvider.value.id, payload, token)
      providers.value = providers.value.map((p) => (p.id === updated.id ? updated : p))
      notice.value = `已更新 DNS 服务商「${updated.name}」。`
    } else {
      const created = await integrationsApi.createDnsProvider(payload, token)
      providers.value = [...providers.value, created]
      notice.value = `已新增 DNS 服务商「${created.name}」。`
    }
    markDataFresh()
    announceStatus(notice.value, 'polite')
    closeProviderModal()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    modalBusy.value = false
  }
}

async function handleTestProvider(provider: ApiSchemas['DnsProvider']) {
  if (!isAdmin.value || testingId.value) return
  testingId.value = provider.id
  localError.value = null
  try {
    const res = await integrationsApi.testDnsProvider(provider.id)
    const testedAt = new Date().toISOString()
    testResults.value = {
      ...testResults.value,
      [provider.id]: { ...res, testedAt },
    }
    providers.value = providers.value.map((p) =>
      p.id === provider.id
        ? { ...p, last_tested_at: testedAt, last_test_ok: res.ok }
        : p,
    )
    notice.value = res.ok
      ? `DNS 服务商「${provider.name}」连接测试成功。`
      : `DNS 服务商「${provider.name}」连接测试失败：${res.error || '未知错误'}`
    announceStatus(notice.value, res.ok ? 'polite' : 'assertive')
  } catch (err) {
    if (err instanceof ApiError) {
      testResults.value = {
        ...testResults.value,
        [provider.id]: { ok: false, error: err.message, testedAt: new Date().toISOString() },
      }
      localError.value = err
    }
  } finally {
    testingId.value = null
  }
}

async function confirmDeleteProvider() {
  if (!isAdmin.value || !deleteTarget.value || deleteBusy.value) return
  const target = deleteTarget.value
  deleteBusy.value = true
  localError.value = null
  try {
    const token = await acquireConfirmationToken({
      action: 'dns.provider.delete',
      actionLabel: `删除 DNS 服务商「${target.name}」`,
      resources: [],
      params: {
        action: 'dns.provider.delete',
        provider_id: target.id,
      },
    })
    if (!token) return
    await integrationsApi.deleteDnsProvider(target.id, token)
    providers.value = providers.value.filter((p) => p.id !== target.id)
    notice.value = `已删除 DNS 服务商「${target.name}」。`
    announceStatus(notice.value, 'polite')
    deleteTarget.value = null
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    deleteBusy.value = false
  }
}

function maskedEntries(provider: ApiSchemas['DnsProvider']): [string, string][] {
  if (!provider.masked_config) return []
  return Object.entries(provider.masked_config).map(([k, v]) => [k, maskSecretDisplay(v)])
}

onMounted(() => {
  void loadProviders(false)
})

onBeforeUnmount(() => {
  form.endpoint_url = ''
  resetCredentialInputs(form.kind)
})
</script>

<template>
  <section class="cp-page" data-testid="dns-providers-view">
    <PageHeader
      title="DNS 服务商"
      :count="visibleProviders.length"
      :count-label="`共 ${visibleProviders.length} 个 DNS 服务商`"
      subtitle="配置 Cloudflare、AWS Route 53、阿里云 DNS、腾讯云 DNSPod 与自定义 DNS Webhook 适配器；凭据与通知 Webhook 严格隔离。"
      show-bell-link
    >
      <template #actions>
        <button
          type="button"
          class="cp-btn"
          data-testid="refresh-dns-providers-btn"
          :disabled="loading || refreshing"
          :aria-busy="refreshing"
          @click="loadProviders(true)"
        >
          <CpIcon name="refresh" :size="16" />
          <span>{{ refreshing ? '刷新中…' : '刷新' }}</span>
        </button>
        <DisabledActionHint
          id="create-dns-provider-hint"
          :disabled="!isAdmin"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
          reason="仅超级管理员（super_admin）可新增或修改 DNS 服务商凭据，普通用户仅可查看可用服务商名称"
        >
          <template #default="{ describedBy, title, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-hero cp-btn-primary"
              data-testid="open-create-dns-provider-btn"
              :disabled="disabled"
              :aria-describedby="describedBy"
              :title="title"
              @click="openCreateModal(kindFilter || 'cloudflare')"
            >
              <CpIcon name="plus" :size="18" />
              <span>新增 DNS 服务商</span>
            </button>
          </template>
        </DisabledActionHint>
      </template>

      <template #below>
        <DnsNavTabs />
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" allow-retry @dismiss="localError = null" @retry="loadProviders(true)" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="dns-providers-notice">
      {{ notice }}
    </div>

    <!-- Adapter type pills + select filter -->
    <div class="cp-int-toolbar">
      <div class="cp-filter-pills" role="group" aria-label="按适配器类型快速筛选">
        <button
          type="button"
          class="cp-filter-pill"
          :class="{ 'is-active': kindFilter === '' }"
          :aria-pressed="kindFilter === ''"
          @click="kindFilter = ''"
        >
          <span>全部适配器</span>
          <span class="cp-num">{{ baseProviders.length }}</span>
        </button>
        <button
          v-for="k in DNS_PROVIDER_KINDS"
          :key="k"
          type="button"
          class="cp-filter-pill"
          :class="{ 'is-active': kindFilter === k }"
          :aria-pressed="kindFilter === k"
          :data-testid="`dns-provider-pill-${k}`"
          @click="kindFilter = kindFilter === k ? '' : k"
        >
          <span>{{ DNS_PROVIDER_META[k].shortLabel }}</span>
          <span class="cp-num">{{ kindCounts[k] }}</span>
        </button>
      </div>

      <div class="cp-int-filter-select-wrap">
        <label for="dns-provider-kind-filter" class="sr-only">按适配器类型筛选</label>
        <select
          id="dns-provider-kind-filter"
          v-model="kindFilter"
          class="cp-select"
          data-testid="dns-provider-kind-filter"
        >
          <option value="">全部 5 种适配器</option>
          <option v-for="k in DNS_PROVIDER_KINDS" :key="k" :value="k">
            {{ DNS_PROVIDER_META[k].label }}
          </option>
        </select>
      </div>
    </div>

    <div v-if="loading" class="cp-skeleton-grid" aria-busy="true" data-testid="dns-providers-loading">
      <div v-for="idx in 3" :key="idx" class="cp-skeleton-card">
        <div class="cp-skeleton-line" style="width: 52%" />
        <div class="cp-skeleton-line" style="width: 85%" />
        <div class="cp-skeleton-line" style="width: 68%" />
      </div>
    </div>

    <EmptyState
      v-else-if="visibleProviders.length === 0"
      icon="dns"
      :title="kindFilter ? `暂无「${DNS_PROVIDER_META[kindFilter].label}」服务商` : '暂无已配置的 DNS 服务商'"
      :description="kindFilter ? '可切换筛选查看其他适配器，或直接接入该类型服务商。' : '支持 Cloudflare、Route 53、AliDNS、DNSPod 与自定义签名 Webhook。'"
      data-testid="dns-providers-empty"
    >
      <template #actions>
        <button v-if="kindFilter" type="button" class="cp-btn" @click="kindFilter = ''">
          查看全部适配器
        </button>
        <button
          v-if="isAdmin"
          type="button"
          class="cp-btn cp-btn-primary"
          @click="openCreateModal(kindFilter || 'cloudflare')"
        >
          接入 DNS 服务商
        </button>
      </template>
    </EmptyState>

    <div v-else class="cp-grid-cards" data-testid="dns-providers-grid" aria-label="DNS 服务商卡片列表">
      <article
        v-for="p in visibleProviders"
        :key="p.id"
        class="cp-card cp-int-entity-card"
        :data-testid="`dns-provider-row-${p.id}`"
      >
        <div class="cp-int-card-head">
          <div class="cp-int-card-identity">
            <span class="cp-int-card-icon" aria-hidden="true">
              <CpIcon :name="p.kind === 'custom_webhook' ? 'bolt' : 'dns'" :size="20" />
            </span>
            <div class="cp-int-card-title-wrap">
              <h2 class="cp-int-card-title">{{ p.name }}</h2>
              <div class="cp-int-card-meta">
                <span class="cp-badge cp-badge-primary">{{ DNS_PROVIDER_META[p.kind]?.label ?? p.kind }}</span>
                <span :class="p.enabled ? 'cp-badge cp-badge-success' : 'cp-badge'">
                  <span class="cp-status-dot" :class="p.enabled ? 'cp-status-dot--success' : 'cp-status-dot--neutral'" />
                  {{ p.enabled ? '已启用' : '已停用' }}
                </span>
              </div>
            </div>
          </div>
        </div>

        <p class="cp-field-help cp-int-card-desc">
          {{ DNS_PROVIDER_META[p.kind]?.description }}
        </p>

        <div class="cp-int-card-panel">
          <div class="cp-int-kv-row">
            <span class="cp-int-kv-label">实例 ID</span>
            <code class="cp-int-breakable">{{ p.id }}</code>
          </div>
          <template v-if="isAdmin">
            <div v-if="p.endpoint_url" class="cp-int-kv-row">
              <span class="cp-int-kv-label">Webhook 端点</span>
              <code class="cp-int-breakable">{{ p.endpoint_url }}</code>
            </div>
            <div class="cp-int-kv-row">
              <span class="cp-int-kv-label">脱敏凭据</span>
              <div v-if="maskedEntries(p).length > 0" class="cp-chip-list">
                <span v-for="[k, v] in maskedEntries(p)" :key="k" class="cp-badge cp-mono">
                  {{ k }}={{ v }}
                </span>
              </div>
              <span v-else class="cp-field-help">凭据已加密保存</span>
            </div>
          </template>
          <div class="cp-int-kv-row">
            <span class="cp-int-kv-label">连接状态</span>
            <div class="cp-int-test-status">
              <span
                v-if="p.last_test_ok === true"
                class="cp-badge cp-badge-success"
              >
                ✓ 连接正常
              </span>
              <span
                v-else-if="p.last_test_ok === false"
                class="cp-badge cp-badge-danger"
              >
                ✕ 测试失败
              </span>
              <span v-else class="cp-badge">未测试</span>
              <span class="cp-field-help cp-num">{{ formatUtcDateTime(p.last_tested_at) }}</span>
            </div>
          </div>
        </div>

        <div
          v-if="testResults[p.id]"
          class="cp-notice-box"
          :class="testResults[p.id]?.ok ? 'cp-notice-success' : 'cp-notice-danger'"
          role="status"
          :data-testid="`dns-provider-test-feedback-${p.id}`"
        >
          <template v-if="testResults[p.id]?.ok">
            ✓ 最近连接校验通过（{{ formatUtcDateTime(testResults[p.id]?.testedAt) }}）
          </template>
          <template v-else>
            ✕ 连接校验失败：{{ testResults[p.id]?.error || '请检查凭据或网络白名单' }}
          </template>
        </div>

        <div v-if="isAdmin" class="cp-int-card-footer">
          <button
            type="button"
            class="cp-btn cp-btn-sm cp-btn-primary"
            :data-testid="`test-dns-provider-${p.id}`"
            :disabled="testingId === p.id"
            :aria-busy="testingId === p.id"
            @click="handleTestProvider(p)"
          >
            <CpIcon name="bolt" :size="15" />
            <span>{{ testingId === p.id ? '测试中…' : '测试连接' }}</span>
          </button>
          <button
            type="button"
            class="cp-btn cp-btn-sm"
            :data-testid="`edit-dns-provider-${p.id}`"
            @click="openEditModal(p)"
          >
            <CpIcon name="edit" :size="15" />
            <span>编辑</span>
          </button>
          <button
            type="button"
            class="cp-btn cp-btn-sm cp-btn-danger"
            :data-testid="`delete-dns-provider-${p.id}`"
            @click="deleteTarget = p"
          >
            <CpIcon name="trash" :size="15" />
            <span>删除</span>
          </button>
        </div>
      </article>
    </div>

    <IntegrationsModal
      :open="modalOpen"
      :title="modalMode === 'create' ? '新增 DNS 服务商适配器' : `编辑 DNS 服务商：${editingProvider?.name ?? ''}`"
      wide
      @close="closeProviderModal"
    >
      <form class="cp-form-stack" @submit.prevent="handleSaveProvider">
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="dns-provider-name">服务商名称</label>
            <input
              id="dns-provider-name"
              v-model="form.name"
              class="cp-input"
              required
              placeholder="例如 主力 Cloudflare 账号"
              data-testid="dns-provider-name-input"
            />
          </div>
          <div class="cp-field-group">
            <label for="dns-provider-kind">适配器类型</label>
            <select
              id="dns-provider-kind"
              :value="form.kind"
              class="cp-select"
              :disabled="modalMode === 'edit'"
              data-testid="dns-provider-kind-select"
              @change="handleKindChange(($event.target as HTMLSelectElement).value as DnsProviderKind)"
            >
              <option v-for="k in DNS_PROVIDER_KINDS" :key="k" :value="k">
                {{ DNS_PROVIDER_META[k].label }}
              </option>
            </select>
          </div>
        </div>

        <p class="cp-notice-box cp-notice-primary">{{ currentMeta.description }}</p>

        <div v-if="modalMode === 'edit' && editingProvider" class="cp-notice-box" data-testid="dns-provider-edit-secret-notice">
          当前已加密凭据摘要（脱敏）：
          <span v-if="maskedEntries(editingProvider).length > 0">
            {{ maskedEntries(editingProvider).map(([k, v]) => `${k}=${v}`).join('，') }}
          </span>
          <span v-else>已加密保存</span>
          。为防止密钥泄露，编辑弹窗永不明文回显旧密钥；留空密钥字段将保留原值。
        </div>

        <div v-if="currentMeta.supportsEndpointUrl" class="cp-field-group">
          <label for="dns-provider-endpoint">自定义 DNS Webhook 端点 (HTTPS)</label>
          <input
            id="dns-provider-endpoint"
            v-model="form.endpoint_url"
            type="url"
            class="cp-input"
            placeholder="https://dns-hook.example.com/v1/records"
            data-testid="dns-provider-endpoint-input"
          />
        </div>

        <div v-for="field in currentMeta.fields" :key="field.key" class="cp-field-group">
          <label :for="`dns-cred-${field.key}`">
            {{ field.label }}
            <span v-if="modalMode === 'create' && field.requiredOnCreate" style="color: var(--cp-danger)">*</span>
          </label>
          <input
            :id="`dns-cred-${field.key}`"
            v-model="credentialInputs[field.key]"
            :type="field.secret ? 'password' : field.inputType === 'number' ? 'number' : 'text'"
            autocomplete="off"
            class="cp-input"
            :placeholder="modalMode === 'edit' && field.secret ? '留空以保留当前加密存储的密钥' : field.placeholder"
            :data-testid="`dns-cred-input-${field.key}`"
          />
        </div>

        <label class="cp-checkbox-row">
          <input v-model="form.enabled" type="checkbox" data-testid="dns-provider-enabled-checkbox" />
          <span>启用此 DNS 服务商适配器</span>
        </label>

        <p v-if="formError" class="cp-field-error" role="alert">{{ formError }}</p>

        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="closeProviderModal">取消</button>
          <button
            type="submit"
            class="cp-btn cp-btn-primary"
            :disabled="modalBusy"
            data-testid="dns-provider-submit-btn"
          >
            {{ modalBusy ? '提交中（需安全重认证）…' : modalMode === 'create' ? '验证重认证并保存' : '更新配置' }}
          </button>
        </div>
      </form>
    </IntegrationsModal>

    <ConfirmDangerModal
      :open="deleteTarget !== null"
      mode="high_risk"
      title="删除 DNS 服务商适配器"
      :resource-name="deleteTarget?.name ?? ''"
      impact-summary="删除后该服务商下未解绑的授权区域将无法继续同步记录，需要 5 分钟安全重认证与单次确认凭证。"
      :requires-reauth="true"
      :loading="deleteBusy"
      @close="deleteTarget = null"
      @request-reauth="auth.openReauthModal(`删除 DNS 服务商「${deleteTarget?.name ?? ''}」`)"
      @confirm="confirmDeleteProvider"
    />
  </section>
</template>

<style scoped>
.cp-int-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.cp-int-filter-select-wrap {
  min-width: 220px;
}

.cp-int-entity-card {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.cp-int-card-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.cp-int-card-identity {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  min-width: 0;
}

.cp-int-card-icon {
  width: 42px;
  height: 42px;
  border-radius: 12px;
  background: var(--cp-primary-bg);
  color: var(--cp-primary-text);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.cp-int-card-title-wrap {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.cp-int-card-title {
  margin: 0;
  font-size: 18px;
  line-height: 24px;
  font-weight: 700;
  color: var(--cp-text);
  overflow-wrap: anywhere;
}

.cp-int-card-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.cp-int-card-desc {
  margin: 0;
}

.cp-int-card-panel {
  background: var(--cp-surface-muted);
  border-radius: var(--cp-radius-sm);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.cp-int-kv-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px 12px;
  font-size: 13px;
}

.cp-int-kv-label {
  color: var(--cp-text-muted);
  font-weight: 500;
}

.cp-int-breakable {
  overflow-wrap: anywhere;
  word-break: break-all;
}

.cp-int-test-status {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.cp-int-card-footer {
  margin-top: auto;
  padding-top: 12px;
  border-top: 1px solid var(--cp-border);
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
</style>
