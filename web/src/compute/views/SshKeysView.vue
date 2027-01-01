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
import { COMMON_LIGHTSAIL_REGIONS, copyToClipboard, downloadTextFile, formatUtcDateTime } from '../helpers'
import '../compute.css'

const auth = useAuthStore()
const isReadonly = computed(() => auth.isReadonly.value)
const canWrite = computed(() => auth.canAccess(['super_admin', 'member']))

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const updatedAt = ref<string | null>(null)

const keys = ref<ApiSchemas['SshKeyItem'][]>([])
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
const regionFilter = ref('')

// Create / Import modal
const createOpen = ref(false)
const createBusy = ref(false)
const createForm = reactive({
  region: 'ap-southeast-1',
  name: '',
  mode: 'generate' as 'generate' | 'import',
  public_key: '',
  is_default: false,
})

// One-time private key display modal
const pemModalOpen = ref(false)
const pemContent = ref('')
const pemKeyName = ref('')

// Rename modal
const renameOpen = ref(false)
const renameTarget = ref<ApiSchemas['SshKeyItem'] | null>(null)
const renameValue = ref('')
const renameBusy = ref(false)

// Delete modal
const deleteOpen = ref(false)
const deleteTarget = ref<ApiSchemas['SshKeyItem'] | null>(null)
const deleteBusy = ref(false)

async function loadKeys(cursor?: string, isManualRefresh = false) {
  if (isManualRefresh) refreshing.value = true
  else loading.value = true
  localError.value = null
  try {
    const res = await computeApi.listSshKeys({
      limit: 50,
      cursor,
      sort_by: 'created_at',
      sort_dir: 'desc',
      region: regionFilter.value || undefined,
    })
    keys.value = res.items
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

async function handleCreateKey() {
  if (isReadonly.value || !createForm.name.trim()) return
  createBusy.value = true
  localError.value = null
  try {
    const created = await computeApi.createSshKey({
      region: createForm.region,
      name: createForm.name.trim(),
      mode: createForm.mode,
      public_key: createForm.mode === 'import' ? createForm.public_key.trim() : null,
      is_default: createForm.is_default,
    })
    createOpen.value = false
    createForm.name = ''
    createForm.public_key = ''
    notice.value = `已添加 SSH 密钥「${created.name}」（指纹：${created.fingerprint}）。`
    if (created.private_download_available) {
      await handleDownloadPrivate(created)
    }
    await loadKeys(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    createBusy.value = false
  }
}

async function handleDownloadPrivate(item: ApiSchemas['SshKeyItem']) {
  if (isReadonly.value || !item.private_download_available) return
  localError.value = null
  try {
    const pem = await computeApi.downloadSshPrivateKey(item.id)
    pemContent.value = pem
    pemKeyName.value = item.name
    pemModalOpen.value = true
    item.private_download_available = false
    notice.value = `已获取「${item.name}」一次性私钥；服务端已立即清除私钥材料，后续不再提供下载。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function handleSetDefault(item: ApiSchemas['SshKeyItem']) {
  if (isReadonly.value) return
  localError.value = null
  try {
    await computeApi.updateSshKey(item.id, { is_default: true })
    notice.value = `已将「${item.name}」设为区域 ${item.region} 的本人默认密钥。`
    await loadKeys(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

function openRename(item: ApiSchemas['SshKeyItem']) {
  renameTarget.value = item
  renameValue.value = item.name
  renameOpen.value = true
}

async function submitRename() {
  if (!renameTarget.value || isReadonly.value || !renameValue.value.trim()) return
  renameBusy.value = true
  localError.value = null
  try {
    await computeApi.updateSshKey(renameTarget.value.id, { name: renameValue.value.trim() })
    renameOpen.value = false
    notice.value = `已重命名密钥为「${renameValue.value.trim()}」。`
    await loadKeys(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    renameBusy.value = false
  }
}

function promptDelete(item: ApiSchemas['SshKeyItem']) {
  deleteTarget.value = item
  deleteOpen.value = true
}

async function confirmDelete() {
  if (!deleteTarget.value || isReadonly.value) return
  deleteBusy.value = true
  localError.value = null
  try {
    await computeApi.deleteSshKey(deleteTarget.value.id)
    deleteOpen.value = false
    notice.value = `已删除 SSH 密钥「${deleteTarget.value.name}」。`
    await loadKeys(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    deleteBusy.value = false
  }
}

function handleExportMetadata() {
  const sanitized = keys.value.map((k) => ({
    id: k.id,
    region: k.region,
    name: k.name,
    fingerprint: k.fingerprint,
    is_default: k.is_default,
    referenced_instance_count: k.referenced_instance_count,
    created_at: k.created_at,
  }))
  downloadTextFile('ssh-keys-metadata.json', JSON.stringify(sanitized, null, 2), 'application/json')
  notice.value = '已导出 SSH 公钥元数据 JSON（不含任何私钥）。'
}

async function goNextPage() {
  if (!pagination.value.has_more || !pagination.value.next_cursor) return
  cursorHistory.value.push(currentCursor.value || '')
  await loadKeys(pagination.value.next_cursor, true)
}

async function goPrevPage() {
  if (cursorHistory.value.length === 0) return
  const prev = cursorHistory.value.pop()
  await loadKeys(prev || undefined, true)
}

onMounted(() => {
  void loadKeys()
})
</script>

<template>
  <div class="cp-compute-page" data-testid="ssh-keys-view">
    <header class="cp-compute-header">
      <div class="cp-compute-title-group">
        <h1>SSH 密钥管理</h1>
        <p class="cp-compute-subtitle">
          按用户与区域严格隔离；新生成私钥仅允许创建者一次性下载，下载后服务端立即清除且永不再次回显。
        </p>
      </div>
      <div class="cp-compute-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="密钥列表" />
        <button type="button" class="cp-btn cp-btn-sm" :disabled="refreshing" @click="loadKeys(currentCursor, true)">
          {{ refreshing ? '刷新中…' : '↻ 刷新' }}
        </button>
        <button type="button" class="cp-btn cp-btn-sm" data-testid="export-ssh-keys-btn" @click="handleExportMetadata">
          导出公钥清单 JSON
        </button>
        <DisabledActionHint
          id="ssh-create-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-primary"
              :disabled="disabled"
              :aria-describedby="describedBy"
              data-testid="create-ssh-key-btn"
              @click="createOpen = true"
            >
              ＋ 生成或导入 SSH 密钥
            </button>
          </template>
        </DisabledActionHint>
      </div>
    </header>

    <ErrorBanner :error="localError" :allow-retry="Boolean(localError?.retryable)" @retry="loadKeys(currentCursor, true)" @dismiss="localError = null" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="ssh-keys-notice">
      {{ notice }}
    </div>

    <section class="cp-card" aria-label="区域筛选">
      <div class="cp-row-actions">
        <label for="ssh-region-filter" style="font-size: 13px; font-weight: 600;">按区域筛选：</label>
        <select
          id="ssh-region-filter"
          v-model="regionFilter"
          class="cp-select"
          style="width: auto; min-width: 200px;"
          data-testid="ssh-region-filter"
          @change="cursorHistory = []; loadKeys(undefined, true)"
        >
          <option value="">全部区域</option>
          <option v-for="r in COMMON_LIGHTSAIL_REGIONS" :key="r.id" :value="r.id">{{ r.name }} ({{ r.id }})</option>
        </select>
      </div>
    </section>

    <section class="cp-card" aria-label="SSH 密钥列表">
      <div v-if="loading" class="cp-loading-box" role="status">正在加载 SSH 密钥…</div>
      <div v-else-if="keys.length === 0" class="cp-empty-state" data-testid="ssh-keys-empty">
        当前区域下暂无 SSH 密钥。
      </div>
      <template v-else>
        <div class="cp-table-wrap">
          <table class="cp-table" data-testid="ssh-keys-table">
            <thead>
              <tr>
                <th>名称 / 默认标记</th>
                <th>区域</th>
                <th>指纹</th>
                <th>引用实例数</th>
                <th>一次性私钥状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="k in keys" :key="k.id" :data-testid="`ssh-key-row-${k.id}`">
                <td>
                  <strong>{{ k.name }}</strong>
                  <span v-if="k.is_default" class="cp-badge cp-badge-primary" style="margin-left: 6px;">默认密钥</span>
                  <div class="cp-field-help">{{ formatUtcDateTime(k.created_at) }}</div>
                </td>
                <td>{{ k.region }}</td>
                <td><code>{{ k.fingerprint }}</code></td>
                <td>{{ k.referenced_instance_count }} 台</td>
                <td>
                  <span v-if="k.private_download_available" class="cp-badge cp-badge-warning">
                    待一次性下载
                  </span>
                  <span v-else class="cp-badge" :data-testid="`pem-purged-${k.id}`">
                    仅保留公钥（不可下载私钥）
                  </span>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <button
                      v-if="k.private_download_available"
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-warning"
                      :disabled="isReadonly"
                      :data-testid="`download-pem-${k.id}`"
                      @click="handleDownloadPrivate(k)"
                    >
                      一次性下载私钥
                    </button>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :disabled="isReadonly || k.is_default"
                      :data-testid="`set-default-ssh-${k.id}`"
                      @click="handleSetDefault(k)"
                    >
                      设为默认
                    </button>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :disabled="isReadonly"
                      :data-testid="`rename-ssh-${k.id}`"
                      @click="openRename(k)"
                    >
                      重命名
                    </button>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-danger"
                      :disabled="isReadonly"
                      :data-testid="`delete-ssh-${k.id}`"
                      @click="promptDelete(k)"
                    >
                      删除
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards">
          <article v-for="k in keys" :key="k.id" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ k.name }}</strong>
              <span class="cp-badge">{{ k.region }}</span>
            </div>
            <div class="cp-field-help">指纹：<code>{{ k.fingerprint }}</code> · 引用：{{ k.referenced_instance_count }} 台</div>
            <div class="cp-row-actions">
              <button v-if="k.private_download_available" type="button" class="cp-btn cp-btn-sm cp-btn-warning" :disabled="isReadonly" @click="handleDownloadPrivate(k)">
                下载一次性私钥
              </button>
              <button type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly || k.is_default" @click="handleSetDefault(k)">设为默认</button>
              <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="isReadonly" @click="promptDelete(k)">删除</button>
            </div>
          </article>
        </div>

        <div class="cp-pagination-bar">
          <span class="cp-field-help">当前 {{ keys.length }} 条记录</span>
          <div class="cp-row-actions">
            <button type="button" class="cp-btn cp-btn-sm" :disabled="cursorHistory.length === 0" @click="goPrevPage">上一页</button>
            <button type="button" class="cp-btn cp-btn-sm" :disabled="!pagination.has_more" @click="goNextPage">下一页</button>
          </div>
        </div>
      </template>
    </section>

    <!-- Create / Import Modal -->
    <ComputeModal :open="createOpen" title="生成或导入 SSH 密钥" @close="createOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleCreateKey">
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="ssh-region">所属区域</label>
            <select id="ssh-region" v-model="createForm.region" class="cp-select" required>
              <option v-for="r in COMMON_LIGHTSAIL_REGIONS" :key="r.id" :value="r.id">{{ r.name }} ({{ r.id }})</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="ssh-name">密钥名称</label>
            <input id="ssh-name" v-model="createForm.name" type="text" class="cp-input" required data-testid="ssh-name-input" />
          </div>
        </div>
        <div class="cp-field-group">
          <label>方式</label>
          <div class="cp-row-actions">
            <label class="cp-check-label">
              <input v-model="createForm.mode" type="radio" value="generate" data-testid="ssh-mode-generate" />
              <span>生成新密钥对（一次性下载私钥）</span>
            </label>
            <label class="cp-check-label">
              <input v-model="createForm.mode" type="radio" value="import" data-testid="ssh-mode-import" />
              <span>导入 OpenSSH 公钥</span>
            </label>
          </div>
        </div>
        <div v-if="createForm.mode === 'import'" class="cp-field-group">
          <label for="ssh-pubkey">OpenSSH 公钥</label>
          <textarea id="ssh-pubkey" v-model="createForm.public_key" rows="3" class="cp-textarea" required placeholder="ssh-ed25519 AAAA..." data-testid="ssh-pubkey-input" />
        </div>
        <label class="cp-check-label">
          <input v-model="createForm.is_default" type="checkbox" />
          <span>设为该区域本人默认密钥</span>
        </label>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="createOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="createBusy" data-testid="ssh-submit-btn">
            {{ createBusy ? '提交中…' : '确认创建' }}
          </button>
        </div>
      </form>
    </ComputeModal>

    <!-- One-time PEM Modal -->
    <ComputeModal :open="pemModalOpen" :title="`一次性私钥下载：${pemKeyName}`" @close="pemModalOpen = false; pemContent = ''">
      <div class="cp-form-stack" data-testid="ssh-pem-modal">
        <div class="cp-notice-box cp-notice-warning">
          <strong>重要安全提示：</strong> 此私钥仅在此弹窗展示一次，服务端已清除存储材料；请立即下载或复制保存。
        </div>
        <pre class="cp-code-box">{{ pemContent }}</pre>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn cp-btn-sm" @click="copyToClipboard(pemContent, 'SSH 私钥')">复制私钥</button>
          <button
            type="button"
            class="cp-btn cp-btn-primary"
            data-testid="save-pem-file-btn"
            @click="downloadTextFile(`${pemKeyName}.pem`, pemContent, 'application/x-pem-file')"
          >
            保存为 .pem 文件
          </button>
          <button type="button" class="cp-btn" @click="pemModalOpen = false; pemContent = ''">关闭并清除视图</button>
        </div>
      </div>
    </ComputeModal>

    <!-- Rename Modal -->
    <ComputeModal :open="renameOpen" title="重命名 SSH 密钥" @close="renameOpen = false">
      <form class="cp-form-stack" @submit.prevent="submitRename">
        <div class="cp-field-group">
          <label for="ssh-rename-input">新名称</label>
          <input id="ssh-rename-input" v-model="renameValue" type="text" class="cp-input" required />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="renameOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="renameBusy">确认修改</button>
        </div>
      </form>
    </ComputeModal>

    <!-- Delete Modal -->
    <ConfirmDangerModal
      v-if="deleteTarget"
      :open="deleteOpen"
      mode="high_risk"
      title="删除 SSH 密钥"
      :resource-name="deleteTarget.name"
      :requires-reauth="false"
      :require-confirm-text="false"
      :impact-summary="
        deleteTarget.referenced_instance_count > 0
          ? `警告：当前有 ${deleteTarget.referenced_instance_count} 台实例引用了此密钥，删除后可能被后端拒绝或影响后续重建。`
          : '删除后不可恢复，仅保留已创建实例内部的既有公钥。'
      "
      :loading="deleteBusy"
      @close="deleteOpen = false"
      @confirm="confirmDelete"
    />
  </div>
</template>

