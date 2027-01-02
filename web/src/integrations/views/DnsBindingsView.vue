<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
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
import { integrationsApi } from '../api'
import '../integrations.css'
import {
  copyToClipboard,
  DNS_PROPAGATION_META,
  DNS_RECORD_STATUS_META,
  DNS_SYNC_STATUS_META,
  formatUtcDateTime,
  normalizeFqdnInput,
  RECORD_MODE_LABELS,
  validateFqdnLabelBoundaries,
  type DnsBinding,
} from '../helpers'

const route = useRoute()
const auth = useAuthStore()
const canWrite = computed(() => !auth.isReadonly.value)

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
let loadSeq = 0

const bindings = ref<DnsBinding[]>([])
const zones = ref<ApiSchemas['DnsZone'][]>([])
const instances = ref<ApiSchemas['InstanceSummary'][]>([])

const searchQuery = ref('')
const zoneFilter = ref(typeof route.query.zone_id === 'string' ? route.query.zone_id : '')
const statusFilter = ref<'' | DnsBinding['status']>('')
const modeFilter = ref<'' | DnsBinding['record_mode']>('')
const syncingId = ref<string | null>(null)
const copiedId = ref<string | null>(null)
let copyTimer: ReturnType<typeof setTimeout> | null = null

// Create / Edit modal
const modalOpen = ref(false)
const modalMode = ref<'create' | 'edit'>('create')
const editingBinding = ref<DnsBinding | null>(null)
const modalBusy = ref(false)
const formError = ref('')

const form = reactive({
  zone_id: '',
  instance_id: '',
  fqdn: '',
  record_mode: 'dualstack' as DnsBinding['record_mode'],
  ttl: 120,
  dns_group: '',
  cloudflare_proxied: false,
  auto_withdraw_on_stop: true,
})

const deleteTarget = ref<DnsBinding | null>(null)
const deleteBusy = ref(false)

const zoneMap = computed(() => {
  const m = new Map<string, ApiSchemas['DnsZone']>()
  for (const z of zones.value) m.set(z.id, z)
  return m
})

const instanceMap = computed(() => {
  const m = new Map<string, ApiSchemas['InstanceSummary']>()
  for (const inst of instances.value) m.set(inst.id, inst)
  return m
})

const conflictBindings = computed(() =>
  bindings.value.filter(
    (b) =>
      b.status === 'conflict' ||
      b.sync_status === 'conflict' ||
      b.a_status === 'conflict' ||
      b.aaaa_status === 'conflict',
  ),
)

const filteredBindings = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return bindings.value.filter((b) => {
    if (zoneFilter.value && b.zone_id !== zoneFilter.value) return false
    if (statusFilter.value && b.status !== statusFilter.value) return false
    if (modeFilter.value && b.record_mode !== modeFilter.value) return false
    if (q) {
      const inst = instanceMap.value.get(b.instance_id)
      const hay = `${b.fqdn} ${b.instance_id} ${inst?.alias ?? ''} ${inst?.public_ipv4 ?? ''} ${inst?.ipv6_addresses?.[0] ?? ''} ${b.dns_group ?? ''}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
})

function zoneNameFor(zoneId: string): string {
  return zoneMap.value.get(zoneId)?.zone_name ?? zoneId
}

function instanceFor(instanceId: string): ApiSchemas['InstanceSummary'] | undefined {
  return instanceMap.value.get(instanceId)
}

function instanceLabelFor(instanceId: string): string {
  const inst = instanceFor(instanceId)
  if (!inst) return instanceId
  return inst.alias || inst.cloud_name
}

function expectedIpsFor(b: DnsBinding): string[] {
  const inst = instanceFor(b.instance_id)
  if (!inst) return []
  const ips: string[] = []
  if (b.record_mode !== 'aaaa_only' && inst.public_ipv4) {
    ips.push(`A: ${inst.public_ipv4}`)
  }
  if (b.record_mode !== 'a_only' && inst.ipv6_addresses?.length) {
    ips.push(`AAAA: ${inst.ipv6_addresses[0]}`)
  }
  return ips
}

function isConflictBinding(b: DnsBinding): boolean {
  return (
    b.status === 'conflict' ||
    b.sync_status === 'conflict' ||
    b.a_status === 'conflict' ||
    b.aaaa_status === 'conflict'
  )
}

function selectedZone(): ApiSchemas['DnsZone'] | undefined {
  return zoneMap.value.get(form.zone_id)
}

async function handleCopyFqdn(b: DnsBinding) {
  const ok = await copyToClipboard(b.fqdn)
  if (!ok) return
  copiedId.value = b.id
  if (copyTimer) clearTimeout(copyTimer)
  copyTimer = setTimeout(() => {
    copiedId.value = null
  }, 1500)
}

async function loadData(isRefresh = false) {
  const seq = ++loadSeq
  if (isRefresh && bindings.value.length > 0) {
    refreshing.value = true
  } else {
    loading.value = true
  }
  localError.value = null
  try {
    const [bRes, zRes] = await Promise.all([
      integrationsApi.listDnsBindings({ limit: 100, sort_by: 'fqdn', sort_dir: 'asc' }),
      integrationsApi.listDnsZones({ limit: 100 }),
    ])
    if (seq !== loadSeq) return
    bindings.value = bRes.items
    zones.value = zRes.items
    try {
      const iRes = await integrationsApi.listInstances({ limit: 100 })
      if (seq === loadSeq) instances.value = iRes.items
    } catch {
      // Optional enrichment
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

function openCreateModal() {
  if (!canWrite.value) return
  modalMode.value = 'create'
  editingBinding.value = null
  form.zone_id = zoneFilter.value || zones.value[0]?.id || ''
  form.instance_id = instances.value[0]?.id || ''
  form.fqdn = ''
  form.record_mode = 'dualstack'
  form.ttl = 120
  form.dns_group = ''
  form.cloudflare_proxied = false
  form.auto_withdraw_on_stop = true
  formError.value = ''
  modalOpen.value = true
}

function openEditModal(b: DnsBinding) {
  if (!canWrite.value) return
  modalMode.value = 'edit'
  editingBinding.value = b
  form.zone_id = b.zone_id
  form.instance_id = b.instance_id
  form.fqdn = b.fqdn
  form.record_mode = b.record_mode
  form.ttl = b.ttl
  form.dns_group = b.dns_group ?? ''
  form.cloudflare_proxied = Boolean(b.cloudflare_proxied)
  form.auto_withdraw_on_stop = true
  formError.value = ''
  modalOpen.value = true
}

async function handleSaveBinding() {
  if (!canWrite.value || modalBusy.value) return
  formError.value = ''
  if (!form.zone_id) {
    formError.value = '请选择授权域名 (Zone)'
    return
  }
  if (!form.instance_id.trim()) {
    formError.value = '请选择或输入目标实例 ID'
    return
  }

  const zone = selectedZone()
  const normalizedFqdn = normalizeFqdnInput(form.fqdn, zone?.zone_name)
  const fqdnErr = validateFqdnLabelBoundaries(normalizedFqdn)
  if (fqdnErr) {
    formError.value = fqdnErr
    return
  }
  if (zone) {
    const cleanZone = zone.zone_name.toLowerCase().replace(/\.+$/, '')
    if (normalizedFqdn !== cleanZone && !normalizedFqdn.endsWith(`.${cleanZone}`)) {
      formError.value = `域名「${normalizedFqdn}」不属于所选授权区域「${cleanZone}」`
      return
    }
  }
  if (!Number.isFinite(form.ttl) || form.ttl < 60 || form.ttl > 86400) {
    formError.value = 'TTL 必须在 60 到 86400 秒之间'
    return
  }

  const body: ApiSchemas['CreateDnsBindingRequest'] = {
    zone_id: form.zone_id,
    instance_id: form.instance_id.trim(),
    fqdn: normalizedFqdn,
    record_mode: form.record_mode,
    ttl: form.ttl,
    dns_group: form.dns_group.trim() || null,
    cloudflare_proxied: form.cloudflare_proxied,
    auto_withdraw_on_stop: form.auto_withdraw_on_stop,
  }

  modalBusy.value = true
  localError.value = null
  try {
    if (modalMode.value === 'edit' && editingBinding.value) {
      const updated = await integrationsApi.updateDnsBinding(editingBinding.value.id, body)
      bindings.value = bindings.value.map((b) => (b.id === updated.id ? updated : b))
      notice.value = `已更新 DDNS 绑定「${updated.fqdn}」。`
    } else {
      const created = await integrationsApi.createDnsBinding(body)
      bindings.value = [...bindings.value, created]
      notice.value = `已创建 DDNS 绑定「${created.fqdn}」并排队同步。`
    }
    markDataFresh()
    announceStatus(notice.value, 'polite')
    modalOpen.value = false
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    modalBusy.value = false
  }
}

async function handleSyncBinding(b: DnsBinding) {
  if (!canWrite.value || syncingId.value) return
  syncingId.value = b.id
  localError.value = null
  try {
    const accepted = await integrationsApi.syncDnsBinding(b.id)
    bindings.value = bindings.value.map((item) =>
      item.id === b.id ? { ...item, status: 'syncing', sync_status: 'syncing' } : item,
    )
    notice.value = `已触发「${b.fqdn}」即时对账同步（状态：${accepted.status}${accepted.job_id ? `，任务 ${accepted.job_id}` : ''}）。`
    announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    syncingId.value = null
  }
}

async function confirmDeleteBinding() {
  if (!canWrite.value || !deleteTarget.value || deleteBusy.value) return
  const target = deleteTarget.value
  deleteBusy.value = true
  localError.value = null
  try {
    const accepted = await integrationsApi.deleteDnsBinding(target.id)
    bindings.value = bindings.value.filter((b) => b.id !== target.id)
    notice.value = `已提交解绑与受管记录撤回「${target.fqdn}」（状态：${accepted.status}）。`
    announceStatus(notice.value, 'polite')
    deleteTarget.value = null
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    deleteBusy.value = false
  }
}

function clearFilters() {
  searchQuery.value = ''
  zoneFilter.value = ''
  statusFilter.value = ''
  modeFilter.value = ''
}

onMounted(() => {
  void loadData(false)
})

onBeforeUnmount(() => {
  if (copyTimer) clearTimeout(copyTimer)
})
</script>

<template>
  <section class="cp-page" data-testid="dns-bindings-view">
    <PageHeader
      title="DDNS 绑定列表"
      :count="filteredBindings.length"
      :count-label="`共 ${filteredBindings.length} 条 DDNS 绑定`"
      subtitle="管理实例/静态 IP 到 FQDN 的 A（IPv4）、AAAA（IPv6）独立或双栈映射，实时跟踪 API 回读与 DNS 传播状态。"
      show-bell-link
    >
      <template #actions>
        <button
          type="button"
          class="cp-btn"
          data-testid="refresh-dns-bindings-btn"
          :disabled="loading || refreshing"
          :aria-busy="refreshing"
          @click="loadData(true)"
        >
          <CpIcon name="refresh" :size="16" />
          <span>{{ refreshing ? '刷新中…' : '刷新' }}</span>
        </button>
        <DisabledActionHint
          id="create-dns-binding-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, title, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-hero cp-btn-primary"
              data-testid="open-create-dns-binding-btn"
              :disabled="disabled"
              :aria-describedby="describedBy"
              :title="title"
              @click="openCreateModal"
            >
              <CpIcon name="plus" :size="18" />
              <span>新增 DDNS 绑定</span>
            </button>
          </template>
        </DisabledActionHint>
      </template>

      <template #below>
        <DnsNavTabs />
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" allow-retry @dismiss="localError = null" @retry="loadData(true)" />

    <div
      v-if="conflictBindings.length > 0"
      class="cp-notice-box cp-notice-danger"
      role="alert"
      aria-live="assertive"
      data-testid="dns-conflicts-warning-banner"
    >
      <strong>⚠ 检测到 {{ conflictBindings.length }} 条 DDNS 绑定存在外部 DNS 记录冲突：</strong>
      系统已自动暂停覆写远端记录以防误伤非受管成员。请点击对应绑定的「冲突裁决」进行差异对比与人工裁决。
    </div>

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="dns-bindings-notice">
      {{ notice }}
    </div>

    <div class="cp-card">
      <div class="cp-filter-bar">
        <div class="cp-filter-item">
          <label for="binding-search-input">搜索 FQDN / 实例 / 分组</label>
          <input
            id="binding-search-input"
            v-model="searchQuery"
            type="search"
            class="cp-input"
            placeholder="输入域名、实例名称或分组"
            data-testid="dns-binding-search-input"
          />
        </div>
        <div class="cp-filter-item">
          <label for="binding-zone-filter">按授权域名筛选</label>
          <select id="binding-zone-filter" v-model="zoneFilter" class="cp-select" data-testid="dns-binding-zone-filter">
            <option value="">全部区域</option>
            <option v-for="z in zones" :key="z.id" :value="z.id">{{ z.zone_name }}</option>
          </select>
        </div>
        <div class="cp-filter-item">
          <label for="binding-mode-filter">解析协议</label>
          <select id="binding-mode-filter" v-model="modeFilter" class="cp-select" data-testid="dns-binding-mode-filter">
            <option value="">全部模式</option>
            <option value="dualstack">双栈 (A + AAAA)</option>
            <option value="a_only">仅 IPv4 (A)</option>
            <option value="aaaa_only">仅 IPv6 (AAAA)</option>
          </select>
        </div>
        <div class="cp-filter-item">
          <label for="binding-status-filter">同步状态</label>
          <select id="binding-status-filter" v-model="statusFilter" class="cp-select" data-testid="dns-binding-status-filter">
            <option value="">全部状态</option>
            <option value="synced">已同步</option>
            <option value="syncing">同步中</option>
            <option value="partial_failure">部分失败 (A/AAAA 差异)</option>
            <option value="conflict">存在外部冲突</option>
            <option value="error">同步错误</option>
            <option value="withdrawn">已撤回</option>
          </select>
        </div>
      </div>
    </div>

    <div v-if="loading" class="cp-table-card" style="padding: 20px" aria-busy="true" data-testid="dns-bindings-loading">
      <div class="cp-skeleton-line" style="width: 45%; margin-bottom: 12px" />
      <div class="cp-skeleton-row" style="margin-bottom: 10px" />
      <div class="cp-skeleton-row" />
    </div>

    <EmptyState
      v-else-if="filteredBindings.length === 0"
      icon="dns"
      :title="searchQuery || zoneFilter || statusFilter || modeFilter ? '没有符合筛选条件的 DDNS 绑定' : '暂无 DDNS 绑定记录'"
      :description="
        searchQuery || zoneFilter || statusFilter || modeFilter
          ? '尝试清空或调整筛选条件查看所有记录。'
          : '创建实例与授权域名的 DDNS 绑定后，系统将自动维护 A / AAAA 记录与回读核验。'
      "
      data-testid="dns-bindings-empty"
    >
      <template #actions>
        <button
          v-if="searchQuery || zoneFilter || statusFilter || modeFilter"
          type="button"
          class="cp-btn"
          @click="clearFilters"
        >
          清除筛选
        </button>
        <button v-if="canWrite" type="button" class="cp-btn cp-btn-primary" @click="openCreateModal">
          创建首条 DDNS 绑定
        </button>
      </template>
    </EmptyState>

    <template v-else>
      <div class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table" aria-label="DDNS 绑定列表">
            <thead>
              <tr>
                <th>记录名称 (FQDN / 区域)</th>
                <th>目标实例与期望 IP</th>
                <th>协议与配置</th>
                <th>回读与 A / AAAA 状态</th>
                <th>同步与传播状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="b in filteredBindings" :key="b.id" :data-testid="`dns-binding-row-${b.id}`">
                <td>
                  <div class="cp-int-fqdn-cell">
                    <RouterLink :to="`/dns/bindings/${b.id}`" class="cp-int-fqdn-link">
                      {{ b.fqdn }}
                    </RouterLink>
                    <button
                      type="button"
                      class="cp-int-copy-btn"
                      :aria-label="`复制域名 ${b.fqdn}`"
                      :title="copiedId === b.id ? '已复制' : '复制域名'"
                      :data-testid="`copy-binding-fqdn-${b.id}`"
                      @click="handleCopyFqdn(b)"
                    >
                      <CpIcon :name="copiedId === b.id ? 'check' : 'copy'" :size="14" />
                    </button>
                  </div>
                  <div class="cp-field-help">区域：{{ zoneNameFor(b.zone_id) }} · v{{ b.version }}</div>
                </td>
                <td>
                  <div class="cp-int-instance-name">{{ instanceLabelFor(b.instance_id) }}</div>
                  <div v-if="expectedIpsFor(b).length > 0" class="cp-chip-list" style="margin-top: 4px">
                    <code v-for="ip in expectedIpsFor(b)" :key="ip" class="cp-int-ip-chip cp-num">{{ ip }}</code>
                  </div>
                  <div class="cp-field-help">ID: <code>{{ b.instance_id }}</code></div>
                </td>
                <td>
                  <div class="cp-chip-list">
                    <span class="cp-badge">{{ RECORD_MODE_LABELS[b.record_mode] }}</span>
                    <span class="cp-badge cp-num">TTL {{ b.ttl }}s</span>
                    <span v-if="b.dns_group" class="cp-badge">分组 {{ b.dns_group }}</span>
                    <span v-if="b.cloudflare_proxied" class="cp-badge cp-badge-warning">CF Proxied</span>
                  </div>
                </td>
                <td>
                  <div class="cp-chip-list">
                    <span
                      :class="DNS_RECORD_STATUS_META[b.a_status ?? 'none'].badgeClass"
                      :data-testid="`binding-a-status-${b.id}`"
                    >
                      A: {{ DNS_RECORD_STATUS_META[b.a_status ?? 'none'].label }}
                    </span>
                    <span
                      :class="DNS_RECORD_STATUS_META[b.aaaa_status ?? 'none'].badgeClass"
                      :data-testid="`binding-aaaa-status-${b.id}`"
                    >
                      AAAA: {{ DNS_RECORD_STATUS_META[b.aaaa_status ?? 'none'].label }}
                    </span>
                  </div>
                </td>
                <td>
                  <div class="cp-chip-list">
                    <span :class="DNS_SYNC_STATUS_META[b.status].badgeClass" :data-testid="`binding-sync-status-${b.id}`">
                      {{ DNS_SYNC_STATUS_META[b.status].icon }} {{ DNS_SYNC_STATUS_META[b.status].label }}
                    </span>
                    <span :class="DNS_PROPAGATION_META[b.propagation_status].badgeClass">
                      {{ DNS_PROPAGATION_META[b.propagation_status].label }}
                    </span>
                  </div>
                  <div class="cp-field-help cp-num">最近同步：{{ formatUtcDateTime(b.last_synced_at) }}</div>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <RouterLink
                      :to="`/dns/bindings/${b.id}`"
                      class="cp-btn cp-btn-sm"
                      :class="{ 'cp-btn-warning': isConflictBinding(b) }"
                      :data-testid="`detail-dns-binding-${b.id}`"
                    >
                      {{ isConflictBinding(b) ? '冲突裁决' : '同步详情' }}
                    </RouterLink>
                    <DisabledActionHint
                      :id="`sync-binding-hint-${b.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :data-testid="`sync-dns-binding-${b.id}`"
                          :disabled="disabled || syncingId === b.id"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="handleSyncBinding(b)"
                        >
                          {{ syncingId === b.id ? '同步中…' : '立即同步' }}
                        </button>
                      </template>
                    </DisabledActionHint>
                    <DisabledActionHint
                      :id="`edit-binding-hint-${b.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :data-testid="`edit-dns-binding-${b.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="openEditModal(b)"
                        >
                          编辑
                        </button>
                      </template>
                    </DisabledActionHint>
                    <DisabledActionHint
                      :id="`delete-binding-hint-${b.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-danger"
                          :data-testid="`delete-dns-binding-${b.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="deleteTarget = b"
                        >
                          解绑
                        </button>
                      </template>
                    </DisabledActionHint>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="cp-mobile-cards" aria-label="DDNS 绑定卡片列表">
        <article v-for="b in filteredBindings" :key="`m-${b.id}`" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <RouterLink :to="`/dns/bindings/${b.id}`" class="cp-int-fqdn-link">
              {{ b.fqdn }}
            </RouterLink>
            <span :class="DNS_SYNC_STATUS_META[b.status].badgeClass">
              {{ DNS_SYNC_STATUS_META[b.status].icon }} {{ DNS_SYNC_STATUS_META[b.status].label }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">目标实例</span>
            <span>{{ instanceLabelFor(b.instance_id) }}</span>
          </div>
          <div v-if="expectedIpsFor(b).length > 0" class="cp-mobile-card-row">
            <span class="cp-text-muted">期望 IP</span>
            <code class="cp-num">{{ expectedIpsFor(b).join(' · ') }}</code>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">A / AAAA</span>
            <span>
              A:{{ DNS_RECORD_STATUS_META[b.a_status ?? 'none'].label }} · AAAA:{{ DNS_RECORD_STATUS_META[b.aaaa_status ?? 'none'].label }}
            </span>
          </div>
          <div class="cp-row-actions">
            <RouterLink
              :to="`/dns/bindings/${b.id}`"
              class="cp-btn cp-btn-sm"
              :class="{ 'cp-btn-warning': isConflictBinding(b) }"
            >
              {{ isConflictBinding(b) ? '冲突裁决' : '同步详情' }}
            </RouterLink>
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="!canWrite || syncingId === b.id"
              @click="handleSyncBinding(b)"
            >
              {{ syncingId === b.id ? '同步中…' : '立即同步' }}
            </button>
          </div>
        </article>
      </div>
    </template>

    <!-- Create / Edit Binding Modal -->
    <IntegrationsModal
      :open="modalOpen"
      :title="modalMode === 'create' ? '新增 DDNS 域名绑定' : `编辑 DDNS 绑定：${editingBinding?.fqdn ?? ''}`"
      wide
      @close="modalOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="handleSaveBinding">
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="binding-zone-select">授权域名 (Zone)</label>
            <select
              id="binding-zone-select"
              v-model="form.zone_id"
              class="cp-select"
              required
              :disabled="modalMode === 'edit'"
              data-testid="binding-zone-select"
            >
              <option value="" disabled>请选择授权域名</option>
              <option v-for="z in zones" :key="z.id" :value="z.id">
                {{ z.zone_name }}{{ z.allowed_suffixes.length ? ` (${z.allowed_suffixes.join(', ')})` : '' }}
              </option>
            </select>
          </div>

          <div class="cp-field-group">
            <label for="binding-instance-input">目标实例 / 静态 IP 绑定实例</label>
            <select
              v-if="instances.length > 0"
              id="binding-instance-input"
              v-model="form.instance_id"
              class="cp-select"
              required
              data-testid="binding-instance-select"
            >
              <option value="" disabled>请选择实例</option>
              <option v-for="inst in instances" :key="inst.id" :value="inst.id">
                {{ inst.alias }} ({{ inst.region }}{{ inst.public_ipv4 ? ` · ${inst.public_ipv4}` : '' }}{{ inst.ipv6_addresses?.[0] ? ` · ${inst.ipv6_addresses[0]}` : '' }}{{ inst.is_static_ip ? ' · 静态IP' : '' }})
              </option>
            </select>
            <input
              v-else
              id="binding-instance-input"
              v-model="form.instance_id"
              class="cp-input"
              required
              placeholder="输入实例 ID"
              data-testid="binding-instance-text-input"
            />
          </div>
        </div>

        <div class="cp-field-group">
          <label for="binding-fqdn-input">FQDN 完整域名或子域前缀</label>
          <input
            id="binding-fqdn-input"
            v-model="form.fqdn"
            class="cp-input"
            required
            placeholder="例如 hk-edge.example.com 或直接输入前缀 hk-edge"
            data-testid="binding-fqdn-input"
          />
          <p v-if="selectedZone()" class="cp-field-help">
            将自动校验标签边界并规范化至区域 <code>{{ selectedZone()?.zone_name }}</code>
            <span v-if="selectedZone()?.allowed_suffixes.length">
              ；允许后缀：{{ selectedZone()?.allowed_suffixes.join(', ') }}
            </span>
          </p>
        </div>

        <div class="cp-grid-3">
          <div class="cp-field-group">
            <label for="binding-mode-select">解析模式</label>
            <select id="binding-mode-select" v-model="form.record_mode" class="cp-select" data-testid="binding-mode-select">
              <option value="dualstack">双栈 (A + AAAA)</option>
              <option value="a_only">仅 IPv4 (A)</option>
              <option value="aaaa_only">仅 IPv6 (AAAA)</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="binding-ttl-input">TTL (秒, 60~86400)</label>
            <input
              id="binding-ttl-input"
              v-model.number="form.ttl"
              type="number"
              min="60"
              max="86400"
              class="cp-input"
              data-testid="binding-ttl-input"
            />
          </div>
          <div class="cp-field-group">
            <label for="binding-group-input">DNS 分组（可选）</label>
            <input
              id="binding-group-input"
              v-model="form.dns_group"
              class="cp-input"
              placeholder="例如 prod-edge"
              data-testid="binding-group-input"
            />
          </div>
        </div>

        <div class="cp-chip-list">
          <label class="cp-checkbox-row">
            <input v-model="form.cloudflare_proxied" type="checkbox" data-testid="binding-cf-proxied-checkbox" />
            <span>启用 Cloudflare 代理 (Proxied)</span>
          </label>
          <label class="cp-checkbox-row">
            <input v-model="form.auto_withdraw_on_stop" type="checkbox" data-testid="binding-withdraw-checkbox" />
            <span>停机或销毁时自动撤回动态记录</span>
          </label>
        </div>

        <p v-if="formError" class="cp-field-error" role="alert">{{ formError }}</p>

        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="modalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="modalBusy" data-testid="binding-submit-btn">
            {{ modalBusy ? '保存中…' : '保存绑定并同步' }}
          </button>
        </div>
      </form>
    </IntegrationsModal>

    <ConfirmDangerModal
      :open="deleteTarget !== null"
      mode="remove_monitoring"
      title="解绑 DDNS 并撤回受管记录"
      :resource-name="deleteTarget?.fqdn ?? ''"
      :generation="deleteTarget?.version"
      impact-summary="解绑后系统将按策略撤回由 CloudPilot 明确托管的 DNS 记录，保留共享记录集中的其他未受管成员。"
      :requires-reauth="false"
      :require-confirm-text="false"
      :loading="deleteBusy"
      @close="deleteTarget = null"
      @confirm="confirmDeleteBinding"
    />
  </section>
</template>

<style scoped>
.cp-int-fqdn-cell {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 100%;
}

.cp-int-fqdn-link {
  font-weight: 700;
  color: var(--cp-primary);
  text-decoration: none;
  overflow-wrap: anywhere;
  word-break: break-word;
}

.cp-int-fqdn-link:hover {
  text-decoration: underline;
}

.cp-int-copy-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 26px;
  height: 26px;
  border-radius: 8px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--cp-text-muted);
  cursor: pointer;
  flex-shrink: 0;
}

.cp-int-copy-btn:hover {
  background: var(--cp-surface-hover);
  color: var(--cp-primary);
}

.cp-int-instance-name {
  font-weight: 600;
  color: var(--cp-text);
}

.cp-int-ip-chip {
  font-size: 12px;
  padding: 2px 8px;
  border-radius: 8px;
  background: var(--cp-surface-muted);
  border: 1px solid var(--cp-border);
  color: var(--cp-text-secondary);
}
</style>
