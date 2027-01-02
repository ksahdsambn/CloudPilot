<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { markDataFresh, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import ComputeModal from '../components/ComputeModal.vue'
import { getInstanceRegionLabel } from '../components/instanceCard'
import { computeApi } from '../api'
import { COMMON_LIGHTSAIL_REGIONS, downloadTextFile, formatUtcDateTime } from '../helpers'
import '../compute.css'

const auth = useAuthStore()
const isReadonly = computed(() => auth.isReadonly.value)
const canWrite = computed(() => auth.canAccess(['super_admin', 'member']))
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const updatedAt = ref<string | null>(null)

const templates = ref<ApiSchemas['LaunchTemplate'][]>([])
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

const accounts = ref<ApiSchemas['CloudAccount'][]>([])
const blueprints = ref<ApiSchemas['BlueprintCatalogItem'][]>([])
const bundles = ref<ApiSchemas['BundleCatalogItem'][]>([])
const firewallTemplates = ref<ApiSchemas['FirewallTemplate'][]>([])

// Create / Edit modal
const modalOpen = ref(false)
const modalMode = ref<'create' | 'edit'>('create')
const editingId = ref<string | null>(null)
const modalBusy = ref(false)

const draft = reactive({
  name: '',
  account_id: '',
  region: 'ap-southeast-1',
  blueprint_id: '',
  bundle_id: '',
  ip_address_type: 'dualstack' as 'dualstack' | 'ipv4' | 'ipv6',
  startup_script: '',
  firewall_template_id: '',
  authorizedUsersCsv: '',
})

// Import JSON modal
const importOpen = ref(false)
const importJson = ref('')
const importBusy = ref(false)

// Delete confirmation
const deleteOpen = ref(false)
const deleteTarget = ref<ApiSchemas['LaunchTemplate'] | null>(null)
const deleteBusy = ref(false)

const currentPageNumber = computed(() => cursorHistory.value.length + 1)

function bundleSpecsSummary(bundleId: string): string {
  const b = bundles.value.find((item) => item.bundle_id === bundleId)
  if (!b) return bundleId
  return `${b.cpu_count}C / ${b.ram_size_gb}G / ${b.disk_size_gb}GB`
}

function blueprintLabel(blueprintId: string): string {
  const bp = blueprints.value.find((item) => item.blueprint_id === blueprintId)
  return bp ? bp.name : blueprintId
}

async function loadTemplates(cursor?: string, isManualRefresh = false) {
  if (isManualRefresh) refreshing.value = true
  else loading.value = true
  localError.value = null
  try {
    const [tplRes, accRes, bpRes, bdRes, fwRes] = await Promise.all([
      computeApi.listTemplates({ limit: 50, cursor, sort_by: 'created_at', sort_dir: 'desc' }),
      computeApi.listAccounts({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listBlueprints().catch(() => []),
      computeApi.listBundles().catch(() => []),
      computeApi.listFirewallTemplates({ limit: 100 }).catch(() => ({ items: [] })),
    ])
    templates.value = tplRes.items
    pagination.value = tplRes.pagination
    currentCursor.value = cursor
    accounts.value = accRes.items
    blueprints.value = bpRes
    bundles.value = bdRes
    firewallTemplates.value = fwRes.items

    if (!draft.account_id && accRes.items.length > 0) draft.account_id = accRes.items[0]!.id
    if (!draft.blueprint_id && bpRes.length > 0) draft.blueprint_id = bpRes[0]!.blueprint_id
    if (!draft.bundle_id && bdRes.length > 0) draft.bundle_id = bdRes[0]!.bundle_id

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
  draft.name = ''
  draft.startup_script = ''
  draft.firewall_template_id = ''
  draft.authorizedUsersCsv = ''
  modalOpen.value = true
}

function openEditModal(tpl: ApiSchemas['LaunchTemplate']) {
  modalMode.value = 'edit'
  editingId.value = tpl.id
  draft.name = tpl.name
  draft.account_id = tpl.account_id
  draft.region = tpl.region
  draft.blueprint_id = tpl.blueprint_id
  draft.bundle_id = tpl.bundle_id
  draft.ip_address_type = tpl.ip_address_type || 'dualstack'
  // Sensitive startup script is NEVER echoed back from server; leave empty unless replacing
  draft.startup_script = ''
  draft.firewall_template_id = ''
  draft.authorizedUsersCsv = (tpl.authorized_user_ids ?? []).join(', ')
  modalOpen.value = true
}

async function handleSaveTemplate() {
  if (isReadonly.value) return
  modalBusy.value = true
  localError.value = null
  try {
    const authIds = draft.authorizedUsersCsv
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    const body: ApiSchemas['CreateTemplateRequest'] = {
      name: draft.name.trim(),
      account_id: draft.account_id,
      region: draft.region,
      blueprint_id: draft.blueprint_id,
      bundle_id: draft.bundle_id,
      ip_address_type: draft.ip_address_type,
      startup_script: draft.startup_script.trim() ? draft.startup_script : null,
      firewall_template_id: draft.firewall_template_id || null,
      authorized_user_ids: authIds.length > 0 ? authIds : undefined,
    }
    if (modalMode.value === 'create') {
      const created = await computeApi.createTemplate(body)
      notice.value = `已创建启动模板「${created.name}」(v${created.version})。`
    } else if (editingId.value) {
      const updated = await computeApi.updateTemplate(editingId.value, body)
      notice.value = `已更新启动模板「${updated.name}」至 v${updated.version}。`
    }
    modalOpen.value = false
    await loadTemplates(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    modalBusy.value = false
  }
}

async function handleCloneTemplate(tpl: ApiSchemas['LaunchTemplate']) {
  if (isReadonly.value) return
  localError.value = null
  try {
    const cloned = await computeApi.cloneTemplate(tpl.id)
    notice.value = `已克隆生成模板「${cloned.name}」(v${cloned.version})。`
    await loadTemplates(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

function handleExportTemplates() {
  const sanitized = templates.value.map((t) => ({
    name: t.name,
    account_id: t.account_id,
    region: t.region,
    blueprint_id: t.blueprint_id,
    bundle_id: t.bundle_id,
    ip_address_type: t.ip_address_type || 'dualstack',
    has_startup_script: Boolean(t.has_startup_script),
    startup_script_sha256: t.startup_script_sha256 || null,
    authorized_user_ids: t.authorized_user_ids || [],
  }))
  downloadTextFile('launch-templates.json', JSON.stringify(sanitized, null, 2), 'application/json')
  notice.value = '已导出启动模板配置（敏感脚本已脱敏，仅保留摘要哈希）。'
}

async function handleImportTemplate() {
  if (isReadonly.value || !importJson.value.trim()) return
  importBusy.value = true
  localError.value = null
  try {
    const parsed = JSON.parse(importJson.value) as
      | Partial<ApiSchemas['CreateTemplateRequest']>
      | Partial<ApiSchemas['CreateTemplateRequest']>[]
    const list = Array.isArray(parsed) ? parsed : [parsed]
    let count = 0
    for (const item of list) {
      if (!item.name || !item.account_id || !item.region || !item.blueprint_id || !item.bundle_id) {
        continue
      }
      await computeApi.createTemplate({
        name: String(item.name),
        account_id: String(item.account_id),
        region: String(item.region),
        blueprint_id: String(item.blueprint_id),
        bundle_id: String(item.bundle_id),
        ip_address_type: item.ip_address_type || 'dualstack',
        startup_script: item.startup_script || null,
        firewall_template_id: item.firewall_template_id || null,
        authorized_user_ids: item.authorized_user_ids,
      })
      count++
    }
    importOpen.value = false
    importJson.value = ''
    notice.value = `已成功导入 ${count} 个启动模板。`
    await loadTemplates(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
    else {
      localError.value = new ApiError({
        status: 422,
        code: 'INVALID_JSON',
        message: '导入 JSON 格式无效，请检查必填字段（name, account_id, region, blueprint_id, bundle_id）。',
        requestId: '',
        retryable: false,
      })
    }
  } finally {
    importBusy.value = false
  }
}

function promptDelete(tpl: ApiSchemas['LaunchTemplate']) {
  deleteTarget.value = tpl
  deleteOpen.value = true
}

async function confirmDelete() {
  if (!deleteTarget.value || isReadonly.value) return
  deleteBusy.value = true
  localError.value = null
  try {
    await computeApi.deleteTemplate(deleteTarget.value.id)
    notice.value = `已删除启动模板「${deleteTarget.value.name}」。`
    deleteOpen.value = false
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
  <div class="cp-page cp-compute-page" data-testid="templates-view">
    <PageHeader
      title="启动模板库"
      :count="pagination.total_count ?? templates.length"
      subtitle="版本化实例启动模板管理；启动脚本加密存储后仅显示 SHA-256 哈希，永不回显明文。"
      show-bell-link
    >
      <template #actions>
        <button
          type="button"
          class="cp-btn cp-btn-icon"
          :disabled="refreshing"
          aria-label="刷新模板列表"
          @click="loadTemplates(currentCursor, true)"
        >
          <CpIcon name="refresh" :size="18" />
        </button>

        <button
          type="button"
          class="cp-btn"
          data-testid="export-templates-btn"
          @click="handleExportTemplates"
        >
          <CpIcon name="download" :size="16" />
          <span>导出 JSON</span>
        </button>

        <DisabledActionHint
          id="tpl-write-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, disabled }">
            <div class="cp-row-actions" :aria-describedby="describedBy">
              <button
                type="button"
                class="cp-btn"
                :disabled="disabled"
                data-testid="open-import-template-btn"
                @click="importOpen = true"
              >
                <CpIcon name="upload" :size="16" />
                <span>导入 JSON</span>
              </button>
              <button
                type="button"
                class="cp-btn cp-btn-primary cp-btn-hero"
                :disabled="disabled"
                data-testid="create-template-btn"
                @click="openCreateModal"
              >
                <CpIcon name="plus" :size="18" />
                <span>新建启动模板</span>
              </button>
            </div>
          </template>
        </DisabledActionHint>
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" :allow-retry="Boolean(localError?.retryable)" @retry="loadTemplates(currentCursor, true)" @dismiss="localError = null" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="templates-notice">
      {{ notice }}
    </div>

    <div v-if="loading" class="cp-skeleton-grid" role="status" aria-label="正在加载启动模板">
      <div v-for="n in 3" :key="n" class="cp-skeleton-card">
        <div class="cp-skeleton-line" style="width: 60%; height: 22px;" />
        <div class="cp-skeleton-row" />
      </div>
    </div>

    <EmptyState
      v-else-if="templates.length === 0"
      icon="instances"
      title="暂无启动模板"
      description="创建版本化启动模板，或在创建服务器向导中保存当前配置。"
      data-testid="templates-empty"
    >
      <template #actions>
        <button
          v-if="canWrite"
          type="button"
          class="cp-btn cp-btn-primary"
          @click="openCreateModal"
        >
          ＋ 新建启动模板
        </button>
      </template>
    </EmptyState>

    <template v-else>
      <section class="cp-grid-cards" aria-label="启动模板卡片列表" data-testid="templates-table">
        <article
          v-for="tpl in templates"
          :key="tpl.id"
          class="cp-card cp-tpl-card"
          :data-testid="`template-row-${tpl.id}`"
        >
          <div class="cp-tpl-card-head">
            <div style="min-width: 0;">
              <h2 class="cp-tpl-name">{{ tpl.name }}</h2>
              <p class="cp-field-help cp-num">
                v{{ tpl.version }} · {{ getInstanceRegionLabel(tpl.region) }} ({{ tpl.region }}) · {{ tpl.account_id }}
              </p>
            </div>
            <span class="cp-badge cp-badge-primary">v{{ tpl.version }}</span>
          </div>

          <!-- 3-Column Spec Strip -->
          <div class="cp-tpl-spec-strip">
            <div class="cp-tpl-spec-col">
              <span class="cp-tpl-spec-label">镜像蓝图</span>
              <strong class="cp-tpl-spec-val" :title="blueprintLabel(tpl.blueprint_id)">
                {{ blueprintLabel(tpl.blueprint_id) }}
              </strong>
            </div>
            <div class="cp-tpl-spec-div" aria-hidden="true" />
            <div class="cp-tpl-spec-col">
              <span class="cp-tpl-spec-label">套餐规格</span>
              <strong class="cp-tpl-spec-val cp-num">{{ bundleSpecsSummary(tpl.bundle_id) }}</strong>
            </div>
            <div class="cp-tpl-spec-div" aria-hidden="true" />
            <div class="cp-tpl-spec-col">
              <span class="cp-tpl-spec-label">协议栈</span>
              <strong class="cp-tpl-spec-val">{{ tpl.ip_address_type || 'dualstack' }}</strong>
            </div>
          </div>

          <div class="cp-tpl-meta-row">
            <span
              v-if="tpl.has_startup_script"
              class="cp-badge cp-badge-primary"
              :data-testid="`script-masked-${tpl.id}`"
            >
              已加密脚本 · SHA256: {{ (tpl.startup_script_sha256 || '').slice(0, 14) }}…
            </span>
            <span v-else class="cp-badge">无启动脚本</span>
            <span class="cp-field-help">
              授权：{{ tpl.authorized_user_ids?.length ? tpl.authorized_user_ids.join(', ') : '仅创建者' }}
            </span>
          </div>

          <div class="cp-field-help cp-num">创建于 {{ formatUtcDateTime(tpl.created_at) }}</div>

          <footer class="cp-tpl-card-footer">
            <RouterLink
              v-if="canWrite"
              :to="{ path: '/instances/create', query: { templateId: tpl.id } }"
              class="cp-btn cp-btn-sm cp-btn-primary"
              :data-testid="`use-template-${tpl.id}`"
            >
              使用创建
            </RouterLink>
            <div class="cp-row-actions" style="margin-left: auto;">
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :disabled="isReadonly"
                :data-testid="`edit-template-${tpl.id}`"
                @click="openEditModal(tpl)"
              >
                编辑
              </button>
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :disabled="isReadonly"
                :data-testid="`clone-template-${tpl.id}`"
                @click="handleCloneTemplate(tpl)"
              >
                复制
              </button>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-danger"
                :disabled="isReadonly"
                :data-testid="`delete-template-${tpl.id}`"
                @click="promptDelete(tpl)"
              >
                删除
              </button>
            </div>
          </footer>
        </article>
      </section>

      <footer class="cp-pagination">
        <span class="cp-field-help cp-num">共 {{ templates.length }} 个模板</span>
        <div class="cp-pagination-pages">
          <button type="button" class="cp-pagination-btn" :disabled="cursorHistory.length === 0" aria-label="上一页" @click="goPrevPage">
            <CpIcon name="chevron-left" :size="16" />
          </button>
          <span class="cp-pagination-btn is-active" aria-current="page">{{ currentPageNumber }}</span>
          <button type="button" class="cp-pagination-btn" :disabled="!pagination.has_more" aria-label="下一页" @click="goNextPage">
            <CpIcon name="chevron-right" :size="16" />
          </button>
        </div>
      </footer>
    </template>

    <!-- Create / Edit Template Modal -->
    <ComputeModal
      :open="modalOpen"
      :title="modalMode === 'create' ? '新建启动模板' : '编辑启动模板（更新将递增版本号）'"
      wide
      @close="modalOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="handleSaveTemplate">
        <div class="cp-field-group">
          <label for="tpl-name">模板名称</label>
          <input id="tpl-name" v-model="draft.name" type="text" class="cp-input" required data-testid="tpl-name-input" />
        </div>
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="tpl-account">云账号</label>
            <select id="tpl-account" v-model="draft.account_id" class="cp-select" required>
              <option v-for="a in accounts" :key="a.id" :value="a.id">{{ a.alias }} ({{ a.id }})</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="tpl-region">区域</label>
            <select id="tpl-region" v-model="draft.region" class="cp-select" required>
              <option v-for="r in COMMON_LIGHTSAIL_REGIONS" :key="r.id" :value="r.id">{{ r.name }} ({{ r.id }})</option>
            </select>
          </div>
        </div>
        <div class="cp-grid-3">
          <div class="cp-field-group">
            <label for="tpl-blueprint">镜像蓝图</label>
            <select id="tpl-blueprint" v-model="draft.blueprint_id" class="cp-select" required>
              <option v-for="bp in blueprints" :key="bp.blueprint_id" :value="bp.blueprint_id">{{ bp.name }}</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="tpl-bundle">套餐规格</label>
            <select id="tpl-bundle" v-model="draft.bundle_id" class="cp-select" required>
              <option v-for="b in bundles" :key="b.bundle_id" :value="b.bundle_id">{{ b.name }}</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="tpl-ip-type">协议栈</label>
            <select id="tpl-ip-type" v-model="draft.ip_address_type" class="cp-select">
              <option value="dualstack">dualstack</option>
              <option value="ipv4">ipv4</option>
              <option value="ipv6">ipv6</option>
            </select>
          </div>
        </div>
        <div class="cp-field-group">
          <label for="tpl-fw">关联防火墙模板（可选）</label>
          <select id="tpl-fw" v-model="draft.firewall_template_id" class="cp-select">
            <option value="">不指定</option>
            <option v-for="fw in firewallTemplates" :key="fw.id" :value="fw.id">{{ fw.name }}</option>
          </select>
        </div>
        <div v-if="isSuperAdmin" class="cp-field-group">
          <label for="tpl-auth-users">授权使用用户 ID（逗号分隔，留空仅限本人）</label>
          <input id="tpl-auth-users" v-model="draft.authorizedUsersCsv" type="text" class="cp-input" placeholder="usr_member_1, usr_member_2" />
        </div>
        <div class="cp-field-group">
          <label for="tpl-script">启动脚本（敏感内容密文保存；编辑时留空则不回显且保持加密哈希）</label>
          <textarea id="tpl-script" v-model="draft.startup_script" rows="3" class="cp-textarea" placeholder="#!/bin/bash..." data-testid="tpl-script-input" />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="modalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="modalBusy" data-testid="tpl-submit-btn">
            {{ modalBusy ? '保存中…' : '保存模板' }}
          </button>
        </div>
      </form>
    </ComputeModal>

    <!-- Import JSON Modal -->
    <ComputeModal :open="importOpen" title="导入启动模板 JSON" @close="importOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleImportTemplate">
        <div class="cp-field-group">
          <label for="tpl-import-json">模板配置 JSON（单个对象或数组）</label>
          <textarea id="tpl-import-json" v-model="importJson" rows="6" class="cp-textarea" required data-testid="tpl-import-textarea" />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="importOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="importBusy" data-testid="tpl-import-submit-btn">
            确认导入
          </button>
        </div>
      </form>
    </ComputeModal>

    <!-- Delete Confirm -->
    <ConfirmDangerModal
      v-if="deleteTarget"
      :open="deleteOpen"
      mode="high_risk"
      title="删除启动模板"
      :resource-name="deleteTarget.name"
      :requires-reauth="false"
      :require-confirm-text="false"
      impact-summary="删除模板后无法再从此模板创建实例，但不影响已创建的运行中实例。"
      :loading="deleteBusy"
      @close="deleteOpen = false"
      @confirm="confirmDelete"
    />
  </div>
</template>

<style scoped>
.cp-tpl-card {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.cp-tpl-card-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.cp-tpl-name {
  margin: 0;
  font-size: 20px;
  line-height: 26px;
  font-weight: 700;
  color: var(--cp-text, #080b0d);
}

.cp-tpl-spec-strip {
  display: grid;
  grid-template-columns: 1fr auto 1fr auto 1fr;
  align-items: center;
  min-height: 58px;
  padding: 8px 12px;
  border-radius: 12px;
  background: var(--cp-surface-muted, #f4f6f9);
}

.cp-tpl-spec-col {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 0 6px;
  min-width: 0;
}

.cp-tpl-spec-label {
  font-size: 11px;
  color: var(--cp-text-muted, #526176);
}

.cp-tpl-spec-val {
  font-size: 13px;
  font-weight: 700;
  color: var(--cp-text, #080b0d);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cp-tpl-spec-div {
  width: 1px;
  height: 28px;
  background: var(--cp-border-decor, #d5dfe9);
}

.cp-tpl-meta-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.cp-tpl-card-footer {
  margin-top: auto;
  padding-top: 12px;
  border-top: 1px solid var(--cp-border, #e3eaf0);
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
</style>
