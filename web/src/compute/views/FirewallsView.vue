<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { markDataFresh, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import ComputeModal from '../components/ComputeModal.vue'
import { computeApi } from '../api'
import { downloadTextFile, formatUtcDateTime, isValidCidrList } from '../helpers'
import '../compute.css'

const auth = useAuthStore()
const isReadonly = computed(() => auth.isReadonly.value)
const canWrite = computed(() => auth.canAccess(['super_admin', 'member']))

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const updatedAt = ref<string | null>(null)

const templates = ref<ApiSchemas['FirewallTemplate'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta']>({
  limit: 50,
  next_cursor: null,
  has_more: false,
  total_count: 0,
  sort_by: 'created_at',
  sort_dir: 'desc',
})
const cursorHistory = ref<string[]>([])
const currentCursor = ref<string | undefined>(undefined)

// Create / Edit modal
const modalOpen = ref(false)
const modalMode = ref<'create' | 'edit'>('create')
const editingId = ref<string | null>(null)
const modalBusy = ref(false)

const draftName = ref('')
const draftDesc = ref('')
const draftRules = ref<ApiSchemas['FirewallRule'][]>([])
const ruleDraft = reactive({
  protocol: 'tcp' as ApiSchemas['FirewallRule']['protocol'],
  from_port: 22,
  to_port: 22,
  cidrs: '0.0.0.0/0',
  ipv6_cidrs: '',
})

// Import JSON modal
const importOpen = ref(false)
const importJson = ref('')
const importBusy = ref(false)

// Delete modal
const deleteOpen = ref(false)
const deleteTarget = ref<ApiSchemas['FirewallTemplate'] | null>(null)
const deleteBusy = ref(false)

async function loadTemplates(cursor?: string, isManualRefresh = false) {
  if (isManualRefresh) refreshing.value = true
  else loading.value = true
  localError.value = null
  try {
    const res = await computeApi.listFirewallTemplates({
      limit: 50,
      cursor,
      sort_by: 'created_at',
      sort_dir: 'desc',
    })
    templates.value = res.items
    pagination.value = res.pagination
    currentCursor.value = cursor
    const ts = new Date().toISOString()
    updatedAt.value = ts
    markDataFresh(ts)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
    refreshing.value = false
  }
}

function openCreateModal() {
  modalMode.value = 'create'
  editingId.value = null
  draftName.value = ''
  draftDesc.value = ''
  draftRules.value = [
    { protocol: 'tcp', from_port: 22, to_port: 22, cidrs: ['0.0.0.0/0'] },
  ]
  modalOpen.value = true
}

function openEditModal(item: ApiSchemas['FirewallTemplate']) {
  modalMode.value = 'edit'
  editingId.value = item.id
  draftName.value = item.name
  draftDesc.value = item.description || ''
  draftRules.value = JSON.parse(JSON.stringify(item.rules))
  modalOpen.value = true
}

function addDraftRule() {
  const cidrs = ruleDraft.cidrs
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  const ipv6Cidrs = ruleDraft.ipv6_cidrs
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  if (cidrs.length > 0 && !isValidCidrList(cidrs, false)) {
    localError.value = new ApiError({
      status: 422,
      code: 'INVALID_CIDR',
      message: 'IPv4 CIDR 格式错误（示例：0.0.0.0/0）。',
      requestId: '',
      retryable: false,
    })
    return
  }
  if (ipv6Cidrs.length > 0 && !isValidCidrList(ipv6Cidrs, true)) {
    localError.value = new ApiError({
      status: 422,
      code: 'INVALID_IPV6_CIDR',
      message: 'IPv6 CIDR 格式错误（示例：::/0）。',
      requestId: '',
      retryable: false,
    })
    return
  }
  draftRules.value.push({
    protocol: ruleDraft.protocol,
    from_port: Number(ruleDraft.from_port),
    to_port: Number(ruleDraft.to_port),
    cidrs,
    ipv6_cidrs: ipv6Cidrs.length > 0 ? ipv6Cidrs : undefined,
  })
}

async function handleSave() {
  if (isReadonly.value || !draftName.value.trim()) return
  modalBusy.value = true
  localError.value = null
  try {
    const body: ApiSchemas['CreateFirewallTemplateRequest'] = {
      name: draftName.value.trim(),
      description: draftDesc.value.trim() || null,
      rules: draftRules.value,
    }
    if (modalMode.value === 'create') {
      const created = await computeApi.createFirewallTemplate(body)
      notice.value = `已创建防火墙模板「${created.name}」。`
    } else if (editingId.value) {
      const updated = await computeApi.updateFirewallTemplate(editingId.value, body)
      notice.value = `已更新防火墙模板「${updated.name}」。`
    }
    modalOpen.value = false
    await loadTemplates(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    modalBusy.value = false
  }
}

function handleExport() {
  const payload = templates.value.map((t) => ({
    name: t.name,
    description: t.description || null,
    rules: t.rules,
  }))
  downloadTextFile('firewall-templates.json', JSON.stringify(payload, null, 2), 'application/json')
  notice.value = '已导出防火墙模板 JSON。'
}

async function handleImport() {
  if (isReadonly.value || !importJson.value.trim()) return
  importBusy.value = true
  localError.value = null
  try {
    const parsed = JSON.parse(importJson.value) as
      | Partial<ApiSchemas['CreateFirewallTemplateRequest']>
      | Partial<ApiSchemas['CreateFirewallTemplateRequest']>[]
    const list = Array.isArray(parsed) ? parsed : [parsed]
    let count = 0
    for (const item of list) {
      if (!item.name || !Array.isArray(item.rules)) continue
      await computeApi.createFirewallTemplate({
        name: String(item.name),
        description: item.description || null,
        rules: item.rules,
      })
      count++
    }
    importOpen.value = false
    importJson.value = ''
    notice.value = `已导入 ${count} 个防火墙模板。`
    await loadTemplates(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
    else {
      localError.value = new ApiError({
        status: 422,
        code: 'INVALID_JSON',
        message: '防火墙模板 JSON 格式无效。',
        requestId: '',
        retryable: false,
      })
    }
  } finally {
    importBusy.value = false
  }
}

function promptDelete(item: ApiSchemas['FirewallTemplate']) {
  deleteTarget.value = item
  deleteOpen.value = true
}

async function confirmDelete() {
  if (!deleteTarget.value || isReadonly.value) return
  deleteBusy.value = true
  localError.value = null
  try {
    await computeApi.deleteFirewallTemplate(deleteTarget.value.id)
    deleteOpen.value = false
    notice.value = `已删除防火墙模板「${deleteTarget.value.name}」。`
    await loadTemplates(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    deleteBusy.value = false
  }
}

async function goNextPage() {
  if (!pagination.value.has_more || !pagination.value.next_cursor) return
  cursorHistory.value.push(currentCursor.value || '')
  await loadTemplates(pagination.value.next_cursor, true)
}

async function goPrevPage() {
  if (cursorHistory.value.length === 0) return
  const prev = cursorHistory.value.pop()
  await loadTemplates(prev || undefined, true)
}

onMounted(() => {
  void loadTemplates()
})
</script>

<template>
  <div class="cp-compute-page" data-testid="firewalls-view">
    <header class="cp-compute-header">
      <div class="cp-compute-title-group">
        <h1>防火墙模板库</h1>
        <p class="cp-compute-subtitle">
          管理 TCP/UDP/ICMP/ICMPv6 端口范围（支持 -1）与 IPv4/IPv6 CIDR 规则模板，支持 JSON 导入导出。
        </p>
      </div>
      <div class="cp-compute-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="防火墙模板" />
        <button type="button" class="cp-btn cp-btn-sm" :disabled="refreshing" @click="loadTemplates(currentCursor, true)">
          {{ refreshing ? '刷新中…' : '↻ 刷新' }}
        </button>
        <button type="button" class="cp-btn cp-btn-sm" data-testid="export-firewalls-btn" @click="handleExport">
          导出 JSON
        </button>
        <DisabledActionHint
          id="fw-write-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, disabled }">
            <div class="cp-row-actions" :aria-describedby="describedBy">
              <button type="button" class="cp-btn cp-btn-sm" :disabled="disabled" data-testid="open-import-fw-btn" @click="importOpen = true">
                导入 JSON
              </button>
              <button type="button" class="cp-btn cp-btn-primary" :disabled="disabled" data-testid="create-firewall-btn" @click="openCreateModal">
                ＋ 新建防火墙模板
              </button>
            </div>
          </template>
        </DisabledActionHint>
      </div>
    </header>

    <ErrorBanner :error="localError" :allow-retry="Boolean(localError?.retryable)" @retry="loadTemplates(currentCursor, true)" @dismiss="localError = null" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="firewalls-notice">
      {{ notice }}
    </div>

    <section class="cp-card" aria-label="防火墙模板列表">
      <div v-if="loading" class="cp-loading-box" role="status">正在加载防火墙模板…</div>
      <div v-else-if="templates.length === 0" class="cp-empty-state" data-testid="firewalls-empty">
        暂无防火墙模板。
      </div>
      <template v-else>
        <div class="cp-table-wrap">
          <table class="cp-table" data-testid="firewalls-table">
            <thead>
              <tr>
                <th>模板名称</th>
                <th>规则明细</th>
                <th>创建时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="fw in templates" :key="fw.id" :data-testid="`firewall-row-${fw.id}`">
                <td>
                  <strong>{{ fw.name }}</strong>
                  <div class="cp-field-help">{{ fw.description || '—' }}</div>
                </td>
                <td>
                  <div class="cp-chip-list">
                    <span v-for="(r, idx) in fw.rules" :key="idx" class="cp-badge">
                      {{ r.protocol.toUpperCase() }} {{ r.from_port }}~{{ r.to_port }} ({{ [...r.cidrs, ...(r.ipv6_cidrs || [])].join(', ') }})
                    </span>
                  </div>
                </td>
                <td>{{ formatUtcDateTime(fw.created_at) }}</td>
                <td>
                  <div class="cp-row-actions">
                    <button type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly" :data-testid="`edit-fw-${fw.id}`" @click="openEditModal(fw)">
                      编辑
                    </button>
                    <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="isReadonly" :data-testid="`delete-fw-${fw.id}`" @click="promptDelete(fw)">
                      删除
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards">
          <article v-for="fw in templates" :key="fw.id" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ fw.name }}</strong>
              <span class="cp-badge">{{ fw.rules.length }} 条规则</span>
            </div>
            <div class="cp-field-help">{{ fw.description || '—' }}</div>
            <div class="cp-row-actions">
              <button type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly" @click="openEditModal(fw)">编辑</button>
              <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="isReadonly" @click="promptDelete(fw)">删除</button>
            </div>
          </article>
        </div>

        <div class="cp-pagination-bar">
          <span class="cp-field-help">共 {{ templates.length }} 个模板</span>
          <div class="cp-row-actions">
            <button type="button" class="cp-btn cp-btn-sm" :disabled="cursorHistory.length === 0" @click="goPrevPage">上一页</button>
            <button type="button" class="cp-btn cp-btn-sm" :disabled="!pagination.has_more" @click="goNextPage">下一页</button>
          </div>
        </div>
      </template>
    </section>

    <!-- Create / Edit Modal -->
    <ComputeModal :open="modalOpen" :title="modalMode === 'create' ? '新建防火墙模板' : '编辑防火墙模板'" wide @close="modalOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleSave">
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="fw-tpl-name">模板名称</label>
            <input id="fw-tpl-name" v-model="draftName" type="text" class="cp-input" required data-testid="fw-name-input" />
          </div>
          <div class="cp-field-group">
            <label for="fw-tpl-desc">说明</label>
            <input id="fw-tpl-desc" v-model="draftDesc" type="text" class="cp-input" />
          </div>
        </div>

        <div class="cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr><th>协议</th><th>端口</th><th>IPv4 CIDR</th><th>IPv6 CIDR</th><th>操作</th></tr>
            </thead>
            <tbody>
              <tr v-for="(r, idx) in draftRules" :key="idx">
                <td>{{ r.protocol }}</td>
                <td>{{ r.from_port }} ~ {{ r.to_port }}</td>
                <td><code>{{ r.cidrs.join(', ') }}</code></td>
                <td><code>{{ r.ipv6_cidrs?.join(', ') || '—' }}</code></td>
                <td><button type="button" class="cp-btn cp-btn-sm cp-btn-danger" @click="draftRules.splice(idx, 1)">移除</button></td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-grid-4" style="align-items: end;">
          <div class="cp-field-group">
            <label for="fw-draft-proto">协议</label>
            <select id="fw-draft-proto" v-model="ruleDraft.protocol" class="cp-select">
              <option value="tcp">tcp</option>
              <option value="udp">udp</option>
              <option value="icmp">icmp</option>
              <option value="icmpv6">icmpv6</option>
              <option value="all">all</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="fw-draft-from">端口起止</label>
            <div style="display: flex; gap: 6px;">
              <input id="fw-draft-from" v-model.number="ruleDraft.from_port" type="number" class="cp-input" min="-1" max="65535" />
              <input v-model.number="ruleDraft.to_port" type="number" class="cp-input" min="-1" max="65535" aria-label="结束端口" />
            </div>
          </div>
          <div class="cp-field-group">
            <label for="fw-draft-cidr">IPv4 CIDR</label>
            <input id="fw-draft-cidr" v-model="ruleDraft.cidrs" type="text" class="cp-input" />
          </div>
          <div class="cp-field-group">
            <label for="fw-draft-v6">IPv6 CIDR</label>
            <div style="display: flex; gap: 6px;">
              <input id="fw-draft-v6" v-model="ruleDraft.ipv6_cidrs" type="text" class="cp-input" placeholder="::/0" />
              <button type="button" class="cp-btn" @click="addDraftRule">添加</button>
            </div>
          </div>
        </div>

        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="modalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="modalBusy" data-testid="fw-submit-btn">
            {{ modalBusy ? '保存中…' : '保存模板' }}
          </button>
        </div>
      </form>
    </ComputeModal>

    <!-- Import JSON -->
    <ComputeModal :open="importOpen" title="导入防火墙模板 JSON" @close="importOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleImport">
        <div class="cp-field-group">
          <label for="fw-import-json">模板 JSON</label>
          <textarea id="fw-import-json" v-model="importJson" rows="6" class="cp-textarea" required data-testid="fw-import-textarea" />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="importOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="importBusy" data-testid="fw-import-submit-btn">导入</button>
        </div>
      </form>
    </ComputeModal>

    <!-- Delete Confirm -->
    <ConfirmDangerModal
      v-if="deleteTarget"
      :open="deleteOpen"
      mode="high_risk"
      title="删除防火墙模板"
      :resource-name="deleteTarget.name"
      :requires-reauth="false"
      :require-confirm-text="false"
      impact-summary="删除模板不影响已下发到云端实例的安全组规则。"
      :loading="deleteBusy"
      @close="deleteOpen = false"
      @confirm="confirmDelete"
    />
  </div>
</template>

