<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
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
import { DNS_PROVIDER_META, ZONE_OPERATIONS } from '../helpers'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
let loadSeq = 0

const zones = ref<ApiSchemas['DnsZone'][]>([])
const providers = ref<ApiSchemas['DnsProvider'][]>([])
const users = ref<ApiSchemas['UserProfile'][]>([])

const providerFilter = ref('')
const searchQuery = ref('')

// Zone create/edit modal
const zoneModalOpen = ref(false)
const zoneModalMode = ref<'create' | 'edit'>('create')
const editingZone = ref<ApiSchemas['DnsZone'] | null>(null)
const zoneBusy = ref(false)
const zoneFormError = ref('')

const zoneForm = reactive({
  provider_id: '',
  zone_name: '',
  allowed_suffixes_text: '',
  max_records: '' as string | number,
  enabled: true,
})

const deleteZoneTarget = ref<ApiSchemas['DnsZone'] | null>(null)
const deleteZoneBusy = ref(false)

// Per-user zone grant modal
const grantModalOpen = ref(false)
const grantTargetZone = ref<ApiSchemas['DnsZone'] | null>(null)
const grantsLoading = ref(false)
const grantsBusy = ref(false)
const grants = ref<ApiSchemas['DnsZoneGrant'][]>([])
const grantFormError = ref('')

const grantForm = reactive({
  user_id: '',
  allowed_suffixes_text: '',
  max_records: 10,
  allowed_operations: ['create', 'update', 'delete'] as ('create' | 'update' | 'delete')[],
})

const providerMap = computed(() => {
  const m = new Map<string, ApiSchemas['DnsProvider']>()
  for (const p of providers.value) m.set(p.id, p)
  return m
})

const userMap = computed(() => {
  const m = new Map<string, ApiSchemas['UserProfile']>()
  for (const u of users.value) m.set(u.id, u)
  return m
})

const filteredZones = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return zones.value.filter((z) => {
    if (providerFilter.value && z.provider_id !== providerFilter.value) return false
    if (q && !z.zone_name.toLowerCase().includes(q)) return false
    return true
  })
})

function providerLabel(providerId: string): string {
  const p = providerMap.value.get(providerId)
  if (!p) return providerId
  const kindLabel = DNS_PROVIDER_META[p.kind]?.shortLabel ?? p.kind
  return `${p.name} (${kindLabel})`
}

function userLabel(userId: string): string {
  const u = userMap.value.get(userId)
  return u ? `${u.display_name || u.username} (@${u.username})` : userId
}

function parseSuffixes(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
}

async function loadData(isRefresh = false) {
  const seq = ++loadSeq
  if (isRefresh && zones.value.length > 0) {
    refreshing.value = true
  } else {
    loading.value = true
  }
  localError.value = null
  try {
    const [zRes, pRes] = await Promise.all([
      integrationsApi.listDnsZones({ limit: 100, sort_by: 'zone_name', sort_dir: 'asc' }),
      integrationsApi.listDnsProviders({ limit: 100, sort_by: 'name', sort_dir: 'asc' }),
    ])
    if (seq !== loadSeq) return
    zones.value = zRes.items
    providers.value = pRes.items
    if (isAdmin.value) {
      try {
        const uRes = await integrationsApi.listUsers({ limit: 100 })
        if (seq === loadSeq) users.value = uRes.items
      } catch {
        // Ignore if user directory unavailable
      }
    }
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

function openCreateZoneModal() {
  if (!isAdmin.value) return
  zoneModalMode.value = 'create'
  editingZone.value = null
  zoneForm.provider_id = providers.value[0]?.id ?? ''
  zoneForm.zone_name = ''
  zoneForm.allowed_suffixes_text = ''
  zoneForm.max_records = '20'
  zoneForm.enabled = true
  zoneFormError.value = ''
  zoneModalOpen.value = true
}

function openEditZoneModal(zone: ApiSchemas['DnsZone']) {
  if (!isAdmin.value) return
  zoneModalMode.value = 'edit'
  editingZone.value = zone
  zoneForm.provider_id = zone.provider_id
  zoneForm.zone_name = zone.zone_name
  zoneForm.allowed_suffixes_text = zone.allowed_suffixes.join(', ')
  zoneForm.max_records = zone.max_records !== null ? String(zone.max_records) : ''
  zoneForm.enabled = zone.enabled
  zoneFormError.value = ''
  zoneModalOpen.value = true
}

async function handleSaveZone() {
  if (!isAdmin.value || zoneBusy.value) return
  zoneFormError.value = ''
  const zoneName = zoneForm.zone_name.trim().toLowerCase().replace(/\.+$/, '')
  if (!zoneForm.provider_id) {
    zoneFormError.value = '请选择关联的 DNS 服务商'
    return
  }
  if (!zoneName || !zoneName.includes('.')) {
    zoneFormError.value = '请输入有效根域名（例如 example.com）'
    return
  }

  const maxRaw = String(zoneForm.max_records ?? '').trim()
  const maxRecords = maxRaw ? Number.parseInt(maxRaw, 10) : null
  if (maxRecords !== null && (!Number.isFinite(maxRecords) || maxRecords < 1)) {
    zoneFormError.value = '最大记录数上限需为大于等于 1 的整数，或留空不限'
    return
  }

  const body: ApiSchemas['CreateDnsZoneRequest'] = {
    provider_id: zoneForm.provider_id,
    zone_name: zoneName,
    allowed_suffixes: parseSuffixes(zoneForm.allowed_suffixes_text),
    max_records: maxRecords,
    enabled: zoneForm.enabled,
  }

  zoneBusy.value = true
  localError.value = null
  try {
    if (zoneModalMode.value === 'edit' && editingZone.value) {
      const updated = await integrationsApi.updateDnsZone(editingZone.value.id, body)
      zones.value = zones.value.map((z) => (z.id === updated.id ? updated : z))
      notice.value = `已更新授权域名「${updated.zone_name}」。`
    } else {
      const created = await integrationsApi.createDnsZone(body)
      zones.value = [...zones.value, created]
      notice.value = `已新增授权域名「${created.zone_name}」。`
    }
    markDataFresh()
    announceStatus(notice.value, 'polite')
    zoneModalOpen.value = false
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    zoneBusy.value = false
  }
}

async function confirmDeleteZone() {
  if (!isAdmin.value || !deleteZoneTarget.value || deleteZoneBusy.value) return
  const target = deleteZoneTarget.value
  deleteZoneBusy.value = true
  localError.value = null
  try {
    await integrationsApi.deleteDnsZone(target.id)
    zones.value = zones.value.filter((z) => z.id !== target.id)
    notice.value = `已移除授权域名「${target.zone_name}」。`
    announceStatus(notice.value, 'polite')
    deleteZoneTarget.value = null
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    deleteZoneBusy.value = false
  }
}

async function openGrantsModal(zone: ApiSchemas['DnsZone']) {
  if (!isAdmin.value) return
  grantTargetZone.value = zone
  grantFormError.value = ''
  grantForm.user_id = users.value[0]?.id ?? ''
  grantForm.allowed_suffixes_text = zone.allowed_suffixes.join(', ')
  grantForm.max_records = zone.max_records ?? 10
  grantForm.allowed_operations = ['create', 'update', 'delete']
  grantModalOpen.value = true
  grantsLoading.value = true
  try {
    grants.value = await integrationsApi.listDnsZoneGrants(zone.id)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    grantsLoading.value = false
  }
}

function editExistingGrant(g: ApiSchemas['DnsZoneGrant']) {
  grantForm.user_id = g.user_id
  grantForm.allowed_suffixes_text = g.allowed_suffixes.join(', ')
  grantForm.max_records = g.max_records
  grantForm.allowed_operations = [...g.allowed_operations]
}

async function handleSaveGrant() {
  if (!isAdmin.value || !grantTargetZone.value || grantsBusy.value) return
  grantFormError.value = ''
  const userId = grantForm.user_id.trim()
  if (!userId) {
    grantFormError.value = '请选择或输入被授权用户的 User ID'
    return
  }
  if (grantForm.max_records < 0 || !Number.isFinite(grantForm.max_records)) {
    grantFormError.value = '记录数上限必须为 >= 0 的整数'
    return
  }
  if (grantForm.allowed_operations.length === 0) {
    grantFormError.value = '请至少选择一项允许操作（create / update / delete）'
    return
  }

  const zone = grantTargetZone.value
  const payload: ApiSchemas['DnsZoneGrant'] = {
    zone_id: zone.id,
    user_id: userId,
    allowed_suffixes: parseSuffixes(grantForm.allowed_suffixes_text),
    max_records: grantForm.max_records,
    allowed_operations: [...grantForm.allowed_operations],
  }

  grantsBusy.value = true
  localError.value = null
  try {
    const token = await acquireConfirmationToken({
      action: 'put_dns_zone_grant',
      actionLabel: `配置域名「${zone.zone_name}」的用户授权`,
      resources: [{ resource_type: 'user', resource_id: userId, generation: 1 }],
      params: payload,
    })
    if (!token) return
    const saved = await integrationsApi.putDnsZoneGrant(zone.id, userId, payload, token)
    const exists = grants.value.some((g) => g.user_id === saved.user_id)
    grants.value = exists
      ? grants.value.map((g) => (g.user_id === saved.user_id ? saved : g))
      : [...grants.value, saved]
    notice.value = `已保存用户 ${userLabel(userId)} 对域名「${zone.zone_name}」的授权配额。`
    announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    grantsBusy.value = false
  }
}

async function handleRevokeGrant(g: ApiSchemas['DnsZoneGrant']) {
  if (!isAdmin.value || !grantTargetZone.value || grantsBusy.value) return
  const zone = grantTargetZone.value
  grantsBusy.value = true
  localError.value = null
  try {
    const token = await acquireConfirmationToken({
      action: 'delete_dns_zone_grant',
      actionLabel: `撤销用户 ${userLabel(g.user_id)} 的域名「${zone.zone_name}」授权`,
      resources: [{ resource_type: 'user', resource_id: g.user_id, generation: 1 }],
      params: {},
    })
    if (!token) return
    await integrationsApi.deleteDnsZoneGrant(zone.id, g.user_id, token)
    grants.value = grants.value.filter((item) => item.user_id !== g.user_id)
    notice.value = `已撤销用户 ${userLabel(g.user_id)} 对域名「${zone.zone_name}」的授权。`
    announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    grantsBusy.value = false
  }
}

function clearFilters() {
  providerFilter.value = ''
  searchQuery.value = ''
}

onMounted(() => {
  void loadData(false)
})
</script>

<template>
  <section class="cp-page" data-testid="dns-zones-view">
    <PageHeader
      title="授权域名与配额"
      :count="filteredZones.length"
      :count-label="`共 ${filteredZones.length} 个授权域名`"
      :subtitle="
        isAdmin
          ? '管理各 DNS 服务商下的授权根域，并按用户分配允许的子域后缀、记录数量上限与允许操作。'
          : '查看本人已获授权的可用域名、允许子域后缀与记录配额上限。'
      "
      show-bell-link
    >
      <template #actions>
        <button
          type="button"
          class="cp-btn"
          data-testid="refresh-dns-zones-btn"
          :disabled="loading || refreshing"
          :aria-busy="refreshing"
          @click="loadData(true)"
        >
          <CpIcon name="refresh" :size="16" />
          <span>{{ refreshing ? '刷新中…' : '刷新' }}</span>
        </button>
        <DisabledActionHint
          id="create-dns-zone-hint"
          :disabled="!isAdmin"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
          reason="仅超级管理员（super_admin）可配置授权域名与按用户分配子域权限"
        >
          <template #default="{ describedBy, title, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-hero cp-btn-primary"
              data-testid="open-create-dns-zone-btn"
              :disabled="disabled"
              :aria-describedby="describedBy"
              :title="title"
              @click="openCreateZoneModal"
            >
              <CpIcon name="plus" :size="18" />
              <span>授权新域名</span>
            </button>
          </template>
        </DisabledActionHint>
      </template>

      <template #below>
        <DnsNavTabs />
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" allow-retry @dismiss="localError = null" @retry="loadData(true)" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="dns-zones-notice">
      {{ notice }}
    </div>

    <div class="cp-card">
      <div class="cp-filter-bar">
        <div class="cp-filter-item">
          <label for="dns-zone-provider-filter">按 DNS 服务商筛选</label>
          <select
            id="dns-zone-provider-filter"
            v-model="providerFilter"
            class="cp-select"
            data-testid="dns-zone-provider-filter"
          >
            <option value="">全部已发现服务商 ({{ providers.length }})</option>
            <option v-for="p in providers" :key="p.id" :value="p.id">
              {{ p.name }} ({{ DNS_PROVIDER_META[p.kind]?.shortLabel ?? p.kind }})
            </option>
          </select>
        </div>
        <div class="cp-filter-item">
          <label for="dns-zone-search">搜索根域名</label>
          <input
            id="dns-zone-search"
            v-model="searchQuery"
            type="search"
            class="cp-input"
            placeholder="例如 example.com"
            data-testid="dns-zone-search-input"
          />
        </div>
        <RouterLink
          v-if="isAdmin"
          to="/dns/providers"
          class="cp-btn"
          data-testid="goto-dns-providers-link"
        >
          <span>管理 DNS 服务商与密钥</span>
          <CpIcon name="arrow-up-right" :size="16" />
        </RouterLink>
      </div>
    </div>

    <div v-if="loading" class="cp-table-card" style="padding: 20px" aria-busy="true" data-testid="dns-zones-loading">
      <div class="cp-skeleton-line" style="width: 48%; margin-bottom: 12px" />
      <div class="cp-skeleton-row" style="margin-bottom: 10px" />
      <div class="cp-skeleton-row" />
    </div>

    <EmptyState
      v-else-if="filteredZones.length === 0"
      icon="globe"
      :title="providerFilter || searchQuery ? '没有匹配的授权域名' : isAdmin ? '暂未配置授权域名' : '当前账号暂未获得授权域名'"
      :description="
        providerFilter || searchQuery
          ? '请尝试调整服务商筛选或搜索关键词。'
          : isAdmin
            ? '先关联已启用的 DNS 服务商并配置根域名及子域配额。'
            : '请联系超级管理员为您分配可用域名区域与记录数配额。'
      "
      data-testid="dns-zones-empty"
    >
      <template #actions>
        <button v-if="providerFilter || searchQuery" type="button" class="cp-btn" @click="clearFilters">
          清除筛选
        </button>
        <button v-if="isAdmin" type="button" class="cp-btn cp-btn-primary" @click="openCreateZoneModal">
          立即授权域名
        </button>
      </template>
    </EmptyState>

    <template v-else>
      <div class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table" aria-label="授权域名列表">
            <thead>
              <tr>
                <th>根域名 (Zone)</th>
                <th>所属 DNS 服务商</th>
                <th>允许子域后缀</th>
                <th style="text-align: right">最大记录上限</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="z in filteredZones" :key="z.id" :data-testid="`dns-zone-row-${z.id}`">
                <td>
                  <strong>{{ z.zone_name }}</strong>
                  <div class="cp-field-help">ID: <code>{{ z.id }}</code></div>
                </td>
                <td>{{ providerLabel(z.provider_id) }}</td>
                <td>
                  <div v-if="z.allowed_suffixes.length > 0" class="cp-chip-list">
                    <span v-for="s in z.allowed_suffixes" :key="s" class="cp-badge">{{ s }}</span>
                  </div>
                  <span v-else class="cp-field-help">默认根域下任意合法标签</span>
                </td>
                <td style="text-align: right" class="cp-num">
                  {{ z.max_records !== null ? `${z.max_records} 条` : '不限' }}
                </td>
                <td>
                  <span :class="z.enabled ? 'cp-badge cp-badge-success' : 'cp-badge'">
                    <span class="cp-status-dot" :class="z.enabled ? 'cp-status-dot--success' : 'cp-status-dot--neutral'" />
                    {{ z.enabled ? '可用' : '已禁用' }}
                  </span>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <RouterLink
                      :to="{ path: '/dns/bindings', query: { zone_id: z.id } }"
                      class="cp-btn cp-btn-sm"
                    >
                      查看绑定
                    </RouterLink>
                    <template v-if="isAdmin">
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-primary"
                        :data-testid="`manage-zone-grants-${z.id}`"
                        @click="openGrantsModal(z)"
                      >
                        按用户授权
                      </button>
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm"
                        :data-testid="`edit-dns-zone-${z.id}`"
                        @click="openEditZoneModal(z)"
                      >
                        编辑
                      </button>
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-danger"
                        :data-testid="`delete-dns-zone-${z.id}`"
                        @click="deleteZoneTarget = z"
                      >
                        移除
                      </button>
                    </template>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="cp-mobile-cards" aria-label="授权域名卡片列表">
        <article v-for="z in filteredZones" :key="`m-${z.id}`" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong>{{ z.zone_name }}</strong>
            <span :class="z.enabled ? 'cp-badge cp-badge-success' : 'cp-badge'">
              {{ z.enabled ? '✓ 可用' : '已禁用' }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">服务商</span>
            <span>{{ providerLabel(z.provider_id) }}</span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">允许后缀</span>
            <span>{{ z.allowed_suffixes.length > 0 ? z.allowed_suffixes.join(', ') : '不限' }}</span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">记录上限</span>
            <span class="cp-num">{{ z.max_records !== null ? `${z.max_records} 条` : '不限' }}</span>
          </div>
          <div class="cp-row-actions">
            <RouterLink :to="{ path: '/dns/bindings', query: { zone_id: z.id } }" class="cp-btn cp-btn-sm">
              查看绑定
            </RouterLink>
            <template v-if="isAdmin">
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-primary"
                @click="openGrantsModal(z)"
              >
                按用户授权
              </button>
              <button type="button" class="cp-btn cp-btn-sm" @click="openEditZoneModal(z)">
                编辑
              </button>
              <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" @click="deleteZoneTarget = z">
                移除
              </button>
            </template>
          </div>
        </article>
      </div>
    </template>

    <!-- Create / Edit Zone Modal -->
    <IntegrationsModal
      :open="zoneModalOpen"
      :title="zoneModalMode === 'create' ? '新增授权 DNS 域名' : `编辑授权域名：${editingZone?.zone_name ?? ''}`"
      @close="zoneModalOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="handleSaveZone">
        <div class="cp-field-group">
          <label for="zone-provider-select">关联 DNS 服务商</label>
          <select
            id="zone-provider-select"
            v-model="zoneForm.provider_id"
            class="cp-select"
            required
            data-testid="zone-provider-select"
          >
            <option value="" disabled>请选择服务商</option>
            <option v-for="p in providers" :key="p.id" :value="p.id">
              {{ p.name }} ({{ DNS_PROVIDER_META[p.kind]?.label ?? p.kind }})
            </option>
          </select>
        </div>

        <div class="cp-field-group">
          <label for="zone-name-input">根域名 (Zone Name)</label>
          <input
            id="zone-name-input"
            v-model="zoneForm.zone_name"
            class="cp-input"
            required
            placeholder="例如 cloudpilot.example.com"
            data-testid="zone-name-input"
          />
        </div>

        <div class="cp-field-group">
          <label for="zone-suffixes-input">允许子域后缀（逗号或空格分隔，可选）</label>
          <input
            id="zone-suffixes-input"
            v-model="zoneForm.allowed_suffixes_text"
            class="cp-input"
            placeholder="例如 .edge, .sg, .us"
            data-testid="zone-suffixes-input"
          />
          <p class="cp-field-help">限定用户在此区域下只能绑定匹配后缀的子域，防止越权覆盖根域或他人前缀。</p>
        </div>

        <div class="cp-field-group">
          <label for="zone-max-records-input">全局最大记录数上限（留空不限）</label>
          <input
            id="zone-max-records-input"
            v-model="zoneForm.max_records"
            type="number"
            min="1"
            class="cp-input"
            data-testid="zone-max-records-input"
          />
        </div>

        <label class="cp-checkbox-row">
          <input v-model="zoneForm.enabled" type="checkbox" data-testid="zone-enabled-checkbox" />
          <span>启用此授权域名</span>
        </label>

        <p v-if="zoneFormError" class="cp-field-error" role="alert">{{ zoneFormError }}</p>

        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="zoneModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="zoneBusy" data-testid="zone-submit-btn">
            {{ zoneBusy ? '保存中…' : '保存域名配置' }}
          </button>
        </div>
      </form>
    </IntegrationsModal>

    <!-- Per-user Zone Grants Modal -->
    <IntegrationsModal
      :open="grantModalOpen"
      :title="`按用户分配子域授权：${grantTargetZone?.zone_name ?? ''}`"
      wide
      @close="grantModalOpen = false"
    >
      <div class="cp-notice-box cp-notice-primary">
        修改或撤销用户 DNS 区域授权属于高危权限变更，提交时将校验 5 分钟安全重认证与单次 <code>X-Confirmation-Token</code>。
      </div>

      <div v-if="grantsLoading" class="cp-skeleton-line" style="width: 100%" />

      <div v-else-if="grants.length === 0" class="cp-notice-box" data-testid="zone-grants-empty">
        该域名暂未分配给任何特定用户。
      </div>

      <div v-else class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table" aria-label="已有用户域名授权">
            <thead>
              <tr>
                <th>用户</th>
                <th>允许后缀</th>
                <th style="text-align: right">记录上限</th>
                <th>允许操作</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="g in grants" :key="g.user_id" :data-testid="`zone-grant-row-${g.user_id}`">
                <td>{{ userLabel(g.user_id) }}</td>
                <td>{{ g.allowed_suffixes.length > 0 ? g.allowed_suffixes.join(', ') : '全部允许后缀' }}</td>
                <td style="text-align: right" class="cp-num">{{ g.max_records }} 条</td>
                <td>{{ g.allowed_operations.join(', ') }}</td>
                <td>
                  <div class="cp-row-actions">
                    <button type="button" class="cp-btn cp-btn-sm" @click="editExistingGrant(g)">编辑</button>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-danger"
                      :disabled="grantsBusy"
                      :data-testid="`revoke-zone-grant-${g.user_id}`"
                      @click="handleRevokeGrant(g)"
                    >
                      撤销
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <form class="cp-form-stack" style="border-top: 1px solid var(--cp-border); padding-top: 12px" @submit.prevent="handleSaveGrant">
        <h3 style="margin: 0; font-size: 15px">新增或更新用户授权</h3>
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="grant-user-select">目标用户</label>
            <select
              v-if="users.length > 0"
              id="grant-user-select"
              v-model="grantForm.user_id"
              class="cp-select"
              data-testid="grant-user-select"
            >
              <option value="" disabled>选择用户</option>
              <option v-for="u in users" :key="u.id" :value="u.id">
                {{ u.display_name || u.username }} (@{{ u.username }} - {{ u.role }})
              </option>
            </select>
            <input
              v-else
              id="grant-user-select"
              v-model="grantForm.user_id"
              class="cp-input"
              placeholder="输入用户 ID (UUID)"
              data-testid="grant-user-input"
            />
          </div>
          <div class="cp-field-group">
            <label for="grant-max-records">用户记录数配额</label>
            <input
              id="grant-max-records"
              v-model.number="grantForm.max_records"
              type="number"
              min="0"
              class="cp-input"
              data-testid="grant-max-records-input"
            />
          </div>
        </div>

        <div class="cp-field-group">
          <label for="grant-suffixes">允许子域后缀（逗号分隔）</label>
          <input
            id="grant-suffixes"
            v-model="grantForm.allowed_suffixes_text"
            class="cp-input"
            placeholder="例如 .alice, .dev"
            data-testid="grant-suffixes-input"
          />
        </div>

        <div class="cp-field-group">
          <label>允许操作权限</label>
          <div class="cp-chip-list">
            <label v-for="op in ZONE_OPERATIONS" :key="op.key" class="cp-checkbox-row">
              <input v-model="grantForm.allowed_operations" type="checkbox" :value="op.key" />
              <span>{{ op.label }}</span>
            </label>
          </div>
        </div>

        <p v-if="grantFormError" class="cp-field-error" role="alert">{{ grantFormError }}</p>

        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="grantModalOpen = false">关闭</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="grantsBusy" data-testid="grant-submit-btn">
            {{ grantsBusy ? '提交中（需重认证）…' : '验证并保存用户授权' }}
          </button>
        </div>
      </form>
    </IntegrationsModal>

    <ConfirmDangerModal
      :open="deleteZoneTarget !== null"
      mode="high_risk"
      title="移除授权域名"
      :resource-name="deleteZoneTarget?.zone_name ?? ''"
      impact-summary="移除后将取消该根域的面板授权与新绑定创建权限。"
      :requires-reauth="false"
      :require-confirm-text="false"
      :loading="deleteZoneBusy"
      @close="deleteZoneTarget = null"
      @confirm="confirmDeleteZone"
    />
  </section>
</template>
