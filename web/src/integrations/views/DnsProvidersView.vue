<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { announceStatus, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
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
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const providers = ref<ApiSchemas['DnsProvider'][]>([])
const kindFilter = ref<'' | DnsProviderKind>('')
const testingId = ref<string | null>(null)
const testResults = ref<Record<string, { ok: boolean; error?: string | null }>>({})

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

const visibleProviders = computed(() => {
  const list = isAdmin.value ? providers.value : providers.value.filter((p) => p.enabled)
  if (!kindFilter.value) return list
  return list.filter((p) => p.kind === kindFilter.value)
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

function openCreateModal() {
  if (!isAdmin.value) return
  modalMode.value = 'create'
  editingProvider.value = null
  form.name = ''
  form.kind = 'cloudflare'
  form.endpoint_url = ''
  form.enabled = true
  formError.value = ''
  resetCredentialInputs('cloudflare')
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

async function loadProviders() {
  loading.value = true
  localError.value = null
  try {
    const res = await integrationsApi.listDnsProviders({ limit: 100, sort_by: 'name', sort_dir: 'asc' })
    providers.value = res.items
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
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
    announceStatus(notice.value, 'polite')
    modalOpen.value = false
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
    testResults.value = {
      ...testResults.value,
      [provider.id]: res,
    }
    providers.value = providers.value.map((p) =>
      p.id === provider.id
        ? { ...p, last_tested_at: new Date().toISOString(), last_test_ok: res.ok }
        : p,
    )
    notice.value = res.ok
      ? `DNS 服务商「${provider.name}」连接测试成功。`
      : `DNS 服务商「${provider.name}」连接测试失败：${res.error || '未知错误'}`
    announceStatus(notice.value, res.ok ? 'polite' : 'assertive')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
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
  void loadProviders()
})
</script>

<template>
  <section class="cp-int-page" data-testid="dns-providers-view">
    <header class="cp-int-header">
      <div class="cp-int-title-group">
        <DataFreshnessBadge :updated-at="updatedAt" label="适配器刷新" />
        <h1>DNS 服务商适配器</h1>
        <p class="cp-int-subtitle">
          配置 Cloudflare、AWS Route 53、阿里云 DNS、腾讯云 DNSPod 与自定义 DNS Webhook 适配器；凭据与通知 Webhook 严格隔离。
        </p>
      </div>
      <div class="cp-int-actions">
        <button
          type="button"
          class="cp-btn"
          data-testid="refresh-dns-providers-btn"
          :disabled="loading"
          @click="loadProviders"
        >
          ↻ 刷新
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
              class="cp-btn cp-btn-primary"
              data-testid="open-create-dns-provider-btn"
              :disabled="disabled"
              :aria-describedby="describedBy"
              :title="title"
              @click="openCreateModal"
            >
              + 新增 DNS 服务商
            </button>
          </template>
        </DisabledActionHint>
      </div>
    </header>

    <DnsNavTabs />

    <ErrorBanner :error="localError" allow-retry @dismiss="localError = null" @retry="loadProviders" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="dns-providers-notice">
      {{ notice }}
    </div>

    <div class="cp-card">
      <div class="cp-filter-bar">
        <div class="cp-filter-item">
          <label for="dns-provider-kind-filter">按适配器类型筛选</label>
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
        <div class="cp-chip-list" aria-label="支持的 DNS 适配器类型">
          <span v-for="k in DNS_PROVIDER_KINDS" :key="k" class="cp-badge">
            {{ DNS_PROVIDER_META[k].shortLabel }}
          </span>
        </div>
      </div>
    </div>

    <div v-if="loading" class="cp-card" aria-busy="true" data-testid="dns-providers-loading">
      <div class="cp-skeleton-line" style="width: 45%; margin-bottom: 10px" />
      <div class="cp-skeleton-line" style="width: 90%; margin-bottom: 8px" />
      <div class="cp-skeleton-line" style="width: 75%" />
    </div>

    <div v-else-if="visibleProviders.length === 0" class="cp-card cp-empty-state" data-testid="dns-providers-empty">
      <p>暂无已配置的 DNS 服务商适配器。</p>
      <button
        v-if="isAdmin"
        type="button"
        class="cp-btn cp-btn-primary"
        @click="openCreateModal"
      >
        接入首个 DNS 服务商
      </button>
    </div>

    <template v-else>
      <div class="cp-card cp-table-wrap">
        <table class="cp-table" aria-label="DNS 服务商列表">
          <thead>
            <tr>
              <th>服务商名称</th>
              <th>适配器类型</th>
              <th>状态</th>
              <th v-if="isAdmin">脱敏凭据 / 端点</th>
              <th>最近连接校验</th>
              <th v-if="isAdmin">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="p in visibleProviders"
              :key="p.id"
              :data-testid="`dns-provider-row-${p.id}`"
            >
              <td>
                <strong>{{ p.name }}</strong>
                <div class="cp-field-help">ID: <code>{{ p.id }}</code></div>
              </td>
              <td>
                <span class="cp-badge cp-badge-primary">{{ DNS_PROVIDER_META[p.kind]?.label ?? p.kind }}</span>
              </td>
              <td>
                <span :class="p.enabled ? 'cp-badge cp-badge-success' : 'cp-badge'">
                  {{ p.enabled ? '✓ 已启用' : '已停用' }}
                </span>
              </td>
              <td v-if="isAdmin">
                <div v-if="p.endpoint_url" class="cp-field-help">
                  端点：<code>{{ p.endpoint_url }}</code>
                </div>
                <div v-if="maskedEntries(p).length > 0" class="cp-chip-list">
                  <span v-for="[k, v] in maskedEntries(p)" :key="k" class="cp-badge">
                    {{ k }}={{ v }}
                  </span>
                </div>
                <span v-else class="cp-field-help">凭据已加密保存</span>
              </td>
              <td>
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
                <div class="cp-field-help">{{ formatUtcDateTime(p.last_tested_at) }}</div>
                <div
                  v-if="testResults[p.id] && !testResults[p.id]?.ok && testResults[p.id]?.error"
                  class="cp-field-error"
                >
                  {{ testResults[p.id]?.error }}
                </div>
              </td>
              <td v-if="isAdmin">
                <div class="cp-row-actions">
                  <button
                    type="button"
                    class="cp-btn cp-btn-sm"
                    :data-testid="`test-dns-provider-${p.id}`"
                    :disabled="testingId === p.id"
                    @click="handleTestProvider(p)"
                  >
                    {{ testingId === p.id ? '测试中…' : '测试连接' }}
                  </button>
                  <button
                    type="button"
                    class="cp-btn cp-btn-sm"
                    :data-testid="`edit-dns-provider-${p.id}`"
                    @click="openEditModal(p)"
                  >
                    编辑
                  </button>
                  <button
                    type="button"
                    class="cp-btn cp-btn-sm cp-btn-danger"
                    :data-testid="`delete-dns-provider-${p.id}`"
                    @click="deleteTarget = p"
                  >
                    删除
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="cp-mobile-cards" aria-label="DNS 服务商卡片列表">
        <article
          v-for="p in visibleProviders"
          :key="`m-${p.id}`"
          class="cp-mobile-card"
        >
          <div class="cp-mobile-card-row">
            <strong>{{ p.name }}</strong>
            <span class="cp-badge cp-badge-primary">{{ DNS_PROVIDER_META[p.kind]?.shortLabel ?? p.kind }}</span>
          </div>
          <div class="cp-mobile-card-row">
            <span>状态</span>
            <span :class="p.enabled ? 'cp-badge cp-badge-success' : 'cp-badge'">
              {{ p.enabled ? '✓ 已启用' : '已停用' }}
            </span>
          </div>
          <div v-if="isAdmin" class="cp-row-actions">
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="testingId === p.id"
              @click="handleTestProvider(p)"
            >
              {{ testingId === p.id ? '测试中…' : '测试连接' }}
            </button>
            <button type="button" class="cp-btn cp-btn-sm" @click="openEditModal(p)">编辑</button>
            <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" @click="deleteTarget = p">删除</button>
          </div>
        </article>
      </div>
    </template>

    <IntegrationsModal
      :open="modalOpen"
      :title="modalMode === 'create' ? '新增 DNS 服务商适配器' : `编辑 DNS 服务商：${editingProvider?.name ?? ''}`"
      wide
      @close="modalOpen = false"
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
          <button type="button" class="cp-btn" @click="modalOpen = false">取消</button>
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
