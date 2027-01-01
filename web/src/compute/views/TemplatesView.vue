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
  <div class="cp-compute-page" data-testid="templates-view">
    <header class="cp-compute-header">
      <div class="cp-compute-title-group">
        <h1>启动模板库</h1>
        <p class="cp-compute-subtitle">
          版本化实例启动模板管理；启动脚本加密存储后仅显示 SHA-256 哈希，永不回显明文。
        </p>
      </div>
      <div class="cp-compute-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="模板列表" />
        <button type="button" class="cp-btn cp-btn-sm" :disabled="refreshing" @click="loadTemplates(currentCursor, true)">
          {{ refreshing ? '刷新中…' : '↻ 刷新' }}
        </button>
        <button type="button" class="cp-btn cp-btn-sm" data-testid="export-templates-btn" @click="handleExportTemplates">
          导出配置 JSON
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
                class="cp-btn cp-btn-sm"
                :disabled="disabled"
                data-testid="open-import-template-btn"
                @click="importOpen = true"
              >
                导入 JSON
              </button>
              <button
                type="button"
                class="cp-btn cp-btn-primary"
                :disabled="disabled"
                data-testid="create-template-btn"
                @click="openCreateModal"
              >
                ＋ 新建启动模板
              </button>
            </div>
          </template>
        </DisabledActionHint>
      </div>
    </header>

    <ErrorBanner :error="localError" :allow-retry="Boolean(localError?.retryable)" @retry="loadTemplates(currentCursor, true)" @dismiss="localError = null" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="templates-notice">
      {{ notice }}
    </div>

    <section class="cp-card" aria-label="启动模板列表">
      <div v-if="loading" class="cp-loading-box" role="status">正在加载启动模板…</div>
      <div v-else-if="templates.length === 0" class="cp-empty-state" data-testid="templates-empty">
        暂无启动模板。
      </div>
      <template v-else>
        <div class="cp-table-wrap">
          <table class="cp-table" data-testid="templates-table">
            <thead>
              <tr>
                <th>模板名称 / 版本</th>
                <th>账号与区域</th>
                <th>镜像 / 套餐 / 网络</th>
                <th>启动脚本脱敏摘要</th>
                <th>授权用户</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="tpl in templates" :key="tpl.id" :data-testid="`template-row-${tpl.id}`">
                <td>
                  <strong>{{ tpl.name }}</strong>
                  <div class="cp-field-help">v{{ tpl.version }} · <code>{{ tpl.id }}</code></div>
                  <div class="cp-field-help">{{ formatUtcDateTime(tpl.created_at) }}</div>
                </td>
                <td>
                  <div>{{ tpl.account_id }}</div>
                  <div class="cp-field-help">{{ tpl.region }}</div>
                </td>
                <td>
                  <div>{{ tpl.blueprint_id }} / {{ tpl.bundle_id }}</div>
                  <div class="cp-field-help">协议栈：{{ tpl.ip_address_type || 'dualstack' }}</div>
                </td>
                <td>
                  <span v-if="tpl.has_startup_script" class="cp-badge cp-badge-primary" :data-testid="`script-masked-${tpl.id}`">
                    已加密存储 · SHA256: {{ (tpl.startup_script_sha256 || '').slice(0, 16) }}…
                  </span>
                  <span v-else class="cp-badge">无启动脚本</span>
                </td>
                <td>{{ tpl.authorized_user_ids?.length ? tpl.authorized_user_ids.join(', ') : '仅创建者' }}</td>
                <td>
                  <div class="cp-row-actions">
                    <RouterLink
                      v-if="canWrite"
                      :to="{ path: '/instances/create', query: { templateId: tpl.id } }"
                      class="cp-btn cp-btn-sm cp-btn-primary"
                      :data-testid="`use-template-${tpl.id}`"
                    >
                      使用创建
                    </RouterLink>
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
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- Mobile Cards -->
        <div class="cp-mobile-cards">
          <article v-for="tpl in templates" :key="tpl.id" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ tpl.name }} (v{{ tpl.version }})</strong>
              <span class="cp-badge">{{ tpl.region }}</span>
            </div>
            <div class="cp-field-help">{{ tpl.blueprint_id }} · {{ tpl.bundle_id }} · {{ tpl.ip_address_type || 'dualstack' }}</div>
            <div class="cp-field-help">
              {{ tpl.has_startup_script ? `脚本已脱敏 (${(tpl.startup_script_sha256 || '').slice(0, 12)}…)` : '无启动脚本' }}
            </div>
            <div class="cp-row-actions">
              <RouterLink v-if="canWrite" :to="{ path: '/instances/create', query: { templateId: tpl.id } }" class="cp-btn cp-btn-sm cp-btn-primary">
                使用创建
              </RouterLink>
              <button type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly" @click="openEditModal(tpl)">编辑</button>
              <button type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly" @click="handleCloneTemplate(tpl)">复制</button>
              <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="isReadonly" @click="promptDelete(tpl)">删除</button>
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

