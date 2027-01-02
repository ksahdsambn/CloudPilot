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
import { formatMoney, formatUtcDateTime, snapshotStateMeta } from '../helpers'
import '../compute.css'

const auth = useAuthStore()
const isReadonly = computed(() => auth.isReadonly.value)
const canWrite = computed(() => auth.canAccess(['super_admin', 'member']))

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const updatedAt = ref<string | null>(null)

const activeTab = ref<'snapshots' | 'policies'>('snapshots')

const snapshots = ref<ApiSchemas['SnapshotItem'][]>([])
const snapPagination = ref<ApiSchemas['PaginationMeta']>({
  limit: 50,
  next_cursor: null,
  has_more: false,
  total_count: 0,
  sort_by: 'created_at',
  sort_dir: 'desc',
})
const snapCursorHistory = ref<string[]>([])
const snapCursor = ref<string | undefined>(undefined)

const policies = ref<ApiSchemas['SnapshotPolicy'][]>([])
const instances = ref<ApiSchemas['InstanceSummary'][]>([])
const bundles = ref<ApiSchemas['BundleCatalogItem'][]>([])
const sshKeys = ref<ApiSchemas['SshKeyItem'][]>([])

// Manual snapshot create modal
const createSnapOpen = ref(false)
const createSnapBusy = ref(false)
const createSnapForm = reactive({
  instance_id: '',
  name: '',
})

// Restore modal
const restoreOpen = ref(false)
const restoreTarget = ref<ApiSchemas['SnapshotItem'] | null>(null)
const restoreBusy = ref(false)
const restoreForm = reactive({
  name_prefix: 'restored-vm',
  bundle_id: '',
  availability_zone: '',
  ssh_key_id: '',
  ip_address_type: 'dualstack' as 'dualstack' | 'ipv4' | 'ipv6',
})

// Snapshot Policy modal
const policyModalOpen = ref(false)
const policyModalMode = ref<'create' | 'edit'>('create')
const editingPolicyId = ref<string | null>(null)
const policyBusy = ref(false)
const policyForm = reactive({
  instance_id: '',
  cron_expr: '0 3 * * *',
  timezone: 'UTC',
  retain_count: 7,
  retain_days: 30,
  enabled: true,
})

// Delete confirmation (snapshot or policy)
const deleteOpen = ref(false)
const deleteKind = ref<'snapshot' | 'policy'>('snapshot')
const deleteSnapTarget = ref<ApiSchemas['SnapshotItem'] | null>(null)
const deletePolicyTarget = ref<ApiSchemas['SnapshotPolicy'] | null>(null)
const deleteBusy = ref(false)

const currentPageNumber = computed(() => snapCursorHistory.value.length + 1)

function instanceLabel(id: string | null | undefined): string {
  if (!id) return '—'
  const inst = instances.value.find((i) => i.id === id)
  return inst ? `${inst.alias} (${inst.region})` : id
}

async function loadAll(cursor?: string, isManualRefresh = false) {
  if (isManualRefresh) refreshing.value = true
  else loading.value = true
  localError.value = null
  try {
    const [snapRes, polRes, instRes, bdRes, keyRes] = await Promise.all([
      computeApi.listSnapshots({ limit: 50, cursor, sort_by: 'created_at', sort_dir: 'desc' }),
      computeApi.listSnapshotPolicies({ limit: 100, sort_by: 'id', sort_dir: 'asc' }),
      computeApi.listInstances({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listBundles().catch(() => []),
      computeApi.listSshKeys({ limit: 100 }).catch(() => ({ items: [] })),
    ])
    snapshots.value = snapRes.items
    snapPagination.value = snapRes.pagination
    snapCursor.value = cursor
    policies.value = polRes.items
    instances.value = instRes.items
    bundles.value = bdRes
    sshKeys.value = keyRes.items

    if (!createSnapForm.instance_id && instRes.items.length > 0) {
      createSnapForm.instance_id = instRes.items[0]!.id
    }
    if (!policyForm.instance_id && instRes.items.length > 0) {
      policyForm.instance_id = instRes.items[0]!.id
    }
    if (!restoreForm.bundle_id && bdRes.length > 0) {
      restoreForm.bundle_id = bdRes[0]!.bundle_id
    }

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

async function handleCreateSnapshot() {
  if (isReadonly.value || !createSnapForm.instance_id || !createSnapForm.name.trim()) return
  createSnapBusy.value = true
  localError.value = null
  try {
    const res = await computeApi.createSnapshot({
      instance_id: createSnapForm.instance_id,
      name: createSnapForm.name.trim(),
    })
    createSnapOpen.value = false
    createSnapForm.name = ''
    notice.value = `已提交手动快照任务（Job: ${res.job_id || 'accepted'}）。`
    await loadAll(snapCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    createSnapBusy.value = false
  }
}

function openRestoreModal(snap: ApiSchemas['SnapshotItem']) {
  restoreTarget.value = snap
  restoreForm.name_prefix = `${snap.name}-restored`
  restoreForm.availability_zone = ''
  restoreForm.ssh_key_id = ''
  restoreForm.ip_address_type = 'dualstack'
  restoreOpen.value = true
}

async function handleRestoreSnapshot() {
  if (!restoreTarget.value || isReadonly.value) return
  restoreBusy.value = true
  localError.value = null
  try {
    const res = await computeApi.restoreSnapshot(restoreTarget.value.id, {
      name_prefix: restoreForm.name_prefix.trim() || 'restored-vm',
      bundle_id: restoreForm.bundle_id,
      availability_zone: restoreForm.availability_zone.trim() || null,
      ssh_key_id: restoreForm.ssh_key_id || null,
      ip_address_type: restoreForm.ip_address_type,
    })
    restoreOpen.value = false
    notice.value = `已提交快照恢复到新实例任务（${res.job_id || res.status_url}），已按当前配额预留额度。`
    await loadAll(snapCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    restoreBusy.value = false
  }
}

function openCreatePolicy() {
  policyModalMode.value = 'create'
  editingPolicyId.value = null
  policyForm.cron_expr = '0 3 * * *'
  policyForm.timezone = 'UTC'
  policyForm.retain_count = 7
  policyForm.retain_days = 30
  policyForm.enabled = true
  policyModalOpen.value = true
}

function openEditPolicy(p: ApiSchemas['SnapshotPolicy']) {
  policyModalMode.value = 'edit'
  editingPolicyId.value = p.id
  policyForm.instance_id = p.instance_id
  policyForm.cron_expr = p.cron_expr
  policyForm.timezone = p.timezone
  policyForm.retain_count = p.retain_count
  policyForm.retain_days = p.retain_days
  policyForm.enabled = p.enabled
  policyModalOpen.value = true
}

async function handleSavePolicy() {
  if (isReadonly.value) return
  policyBusy.value = true
  localError.value = null
  try {
    const body: ApiSchemas['CreateSnapshotPolicyRequest'] = {
      instance_id: policyForm.instance_id,
      cron_expr: policyForm.cron_expr.trim(),
      timezone: policyForm.timezone.trim() || 'UTC',
      retain_count: Number(policyForm.retain_count) || 1,
      retain_days: Number(policyForm.retain_days) || 1,
      enabled: policyForm.enabled,
    }
    if (policyModalMode.value === 'create') {
      await computeApi.createSnapshotPolicy(body)
      notice.value = '已创建定时快照保留策略。'
    } else if (editingPolicyId.value) {
      await computeApi.updateSnapshotPolicy(editingPolicyId.value, body)
      notice.value = '已更新定时快照保留策略。'
    }
    policyModalOpen.value = false
    await loadAll(snapCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    policyBusy.value = false
  }
}

function promptDeleteSnapshot(snap: ApiSchemas['SnapshotItem']) {
  deleteKind.value = 'snapshot'
  deleteSnapTarget.value = snap
  deletePolicyTarget.value = null
  deleteOpen.value = true
}

function promptDeletePolicy(pol: ApiSchemas['SnapshotPolicy']) {
  deleteKind.value = 'policy'
  deletePolicyTarget.value = pol
  deleteSnapTarget.value = null
  deleteOpen.value = true
}

async function confirmDelete() {
  if (isReadonly.value) return
  deleteBusy.value = true
  localError.value = null
  try {
    if (deleteKind.value === 'snapshot' && deleteSnapTarget.value) {
      await computeApi.deleteSnapshot(deleteSnapTarget.value.id)
      notice.value = `已提交删除快照「${deleteSnapTarget.value.name}」。`
    } else if (deleteKind.value === 'policy' && deletePolicyTarget.value) {
      await computeApi.deleteSnapshotPolicy(deletePolicyTarget.value.id)
      notice.value = `已删除定时快照策略 ${deletePolicyTarget.value.id}。`
    }
    deleteOpen.value = false
    await loadAll(snapCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    deleteBusy.value = false
  }
}

async function goNextPage() {
  if (!snapPagination.value.has_more || !snapPagination.value.next_cursor) return
  snapCursorHistory.value.push(snapCursor.value || '')
  await loadAll(snapPagination.value.next_cursor, true)
}

async function goPrevPage() {
  if (snapCursorHistory.value.length === 0) return
  const prev = snapCursorHistory.value.pop()
  await loadAll(prev || undefined, true)
}

onMounted(() => {
  void loadAll()
})
</script>

<template>
  <div class="cp-page cp-compute-page" data-testid="snapshots-view">
    <PageHeader
      title="快照与定时策略"
      :count="snapPagination.total_count ?? snapshots.length"
      subtitle="管理手动快照与定时自动快照策略（按保留数量与天数自动清理）；支持同归属人恢复到新实例。"
      show-bell-link
    >
      <template #actions>
        <button
          type="button"
          class="cp-btn cp-btn-icon"
          :disabled="refreshing"
          aria-label="刷新快照列表"
          @click="loadAll(snapCursor, true)"
        >
          <CpIcon name="refresh" :size="18" />
        </button>

        <RouterLink to="/automation/snapshot-policies" class="cp-btn">
          <span>自动化策略页</span>
          <CpIcon name="arrow-up-right" :size="15" />
        </RouterLink>

        <DisabledActionHint
          id="snap-write-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, disabled }">
            <div class="cp-row-actions" :aria-describedby="describedBy">
              <button
                type="button"
                class="cp-btn"
                :disabled="disabled"
                data-testid="create-policy-btn"
                @click="openCreatePolicy"
              >
                <CpIcon name="clock" :size="16" />
                <span>新建定时策略</span>
              </button>
              <button
                type="button"
                class="cp-btn cp-btn-primary cp-btn-hero"
                :disabled="disabled"
                data-testid="create-snapshot-btn"
                @click="createSnapOpen = true"
              >
                <CpIcon name="plus" :size="18" />
                <span>创建手动快照</span>
              </button>
            </div>
          </template>
        </DisabledActionHint>
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" :allow-retry="Boolean(localError?.retryable)" @retry="loadAll(snapCursor, true)" @dismiss="localError = null" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="snapshots-notice">
      {{ notice }}
    </div>

    <div class="cp-notice-box cp-notice-primary">
      <strong>费用与安全提示：</strong> 实例快照按容量独立产生云端存储月费；快照仅允许同一归属人恢复到新实例，禁止跨用户恢复。
    </div>

    <nav class="cp-tabs-underline" role="tablist" aria-label="快照视图切换">
      <button
        type="button"
        role="tab"
        class="cp-tab-underline"
        :class="{ 'is-active': activeTab === 'snapshots' }"
        :aria-selected="activeTab === 'snapshots'"
        data-testid="tab-snapshots"
        @click="activeTab = 'snapshots'"
      >
        手动与定时快照 ({{ snapshots.length }})
      </button>
      <button
        type="button"
        role="tab"
        class="cp-tab-underline"
        :class="{ 'is-active': activeTab === 'policies' }"
        :aria-selected="activeTab === 'policies'"
        data-testid="tab-snapshot-policies"
        @click="activeTab = 'policies'"
      >
        定时快照保留策略 ({{ policies.length }})
      </button>
    </nav>

    <!-- Tab 1: Snapshots -->
    <template v-if="activeTab === 'snapshots'">
      <div v-if="loading" class="cp-table-card" style="padding: 20px;" role="status" aria-label="正在加载快照">
        <div class="cp-form-stack">
          <div v-for="n in 4" :key="n" class="cp-skeleton-row" />
        </div>
      </div>

      <EmptyState
        v-else-if="snapshots.length === 0"
        icon="snapshot"
        title="暂无快照记录"
        description="您可以手动创建实例快照，或配置定时快照保留策略。"
        data-testid="snapshots-empty"
      >
        <template #actions>
          <button v-if="canWrite" type="button" class="cp-btn cp-btn-primary" @click="createSnapOpen = true">
            ＋ 创建手动快照
          </button>
        </template>
      </EmptyState>

      <template v-else>
        <section class="cp-table-card" aria-label="快照列表">
          <div class="cp-table-wrap">
            <table class="cp-table" data-testid="snapshots-table">
              <thead>
                <tr>
                  <th>快照名称</th>
                  <th>源实例 / 区域</th>
                  <th>容量 / 预估月费</th>
                  <th>状态</th>
                  <th>创建时间</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="s in snapshots" :key="s.id" :data-testid="`snapshot-row-${s.id}`">
                  <td>
                    <div class="cp-row-actions">
                      <CpIcon name="snapshot" :size="16" style="color: var(--cp-primary);" />
                      <strong>{{ s.name }}</strong>
                    </div>
                    <div class="cp-field-help"><code>{{ s.id }}</code></div>
                  </td>
                  <td>
                    <div>{{ instanceLabel(s.source_instance_id) }}</div>
                    <div class="cp-field-help">{{ getInstanceRegionLabel(s.region) }} · {{ s.region }}</div>
                  </td>
                  <td class="cp-num">
                    <div>{{ s.size_gb }} GB</div>
                    <div class="cp-field-help">预估月费：{{ formatMoney(s.estimated_monthly_cost) }}</div>
                  </td>
                  <td>
                    <span :class="snapshotStateMeta(s.state).badgeClass">
                      {{ snapshotStateMeta(s.state).label }}
                    </span>
                  </td>
                  <td class="cp-num">{{ formatUtcDateTime(s.created_at) }}</td>
                  <td>
                    <div class="cp-row-actions">
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-primary"
                        :disabled="isReadonly || s.state !== 'available'"
                        :data-testid="`restore-snapshot-${s.id}`"
                        @click="openRestoreModal(s)"
                      >
                        恢复到新实例
                      </button>
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-danger"
                        :disabled="isReadonly"
                        :data-testid="`delete-snapshot-${s.id}`"
                        @click="promptDeleteSnapshot(s)"
                      >
                        删除
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="cp-mobile-cards" style="padding: 12px;">
            <article v-for="s in snapshots" :key="s.id" class="cp-mobile-card">
              <div class="cp-mobile-card-row">
                <strong>{{ s.name }}</strong>
                <span :class="snapshotStateMeta(s.state).badgeClass">{{ snapshotStateMeta(s.state).label }}</span>
              </div>
              <div class="cp-field-help cp-num">{{ s.size_gb }} GB · {{ getInstanceRegionLabel(s.region) }} · {{ formatMoney(s.estimated_monthly_cost) }}/月</div>
              <div class="cp-row-actions">
                <button type="button" class="cp-btn cp-btn-sm cp-btn-primary" :disabled="isReadonly || s.state !== 'available'" @click="openRestoreModal(s)">
                  恢复到新实例
                </button>
                <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="isReadonly" @click="promptDeleteSnapshot(s)">删除</button>
              </div>
            </article>
          </div>
        </section>

        <footer class="cp-pagination">
          <span class="cp-field-help cp-num">当前 {{ snapshots.length }} 条快照</span>
          <div class="cp-pagination-pages">
            <button type="button" class="cp-pagination-btn" :disabled="snapCursorHistory.length === 0" aria-label="上一页" @click="goPrevPage">
              <CpIcon name="chevron-left" :size="16" />
            </button>
            <span class="cp-pagination-btn is-active" aria-current="page">{{ currentPageNumber }}</span>
            <button type="button" class="cp-pagination-btn" :disabled="!snapPagination.has_more" aria-label="下一页" @click="goNextPage">
              <CpIcon name="chevron-right" :size="16" />
            </button>
          </div>
        </footer>
      </template>
    </template>

    <!-- Tab 2: Snapshot Policies -->
    <template v-else>
      <EmptyState
        v-if="policies.length === 0"
        icon="clock"
        title="暂无定时快照保留策略"
        description="为实例配置周期性自动快照与保留策略，到期自动清理。"
        data-testid="policies-empty"
      >
        <template #actions>
          <button v-if="canWrite" type="button" class="cp-btn cp-btn-primary" @click="openCreatePolicy">
            ＋ 新建定时策略
          </button>
        </template>
      </EmptyState>

      <section v-else class="cp-table-card" aria-label="定时快照策略列表">
        <div class="cp-table-wrap">
          <table class="cp-table" data-testid="snapshot-policies-table">
            <thead>
              <tr>
                <th>目标实例</th>
                <th>Cron 表达式</th>
                <th>时区</th>
                <th>保留策略</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="p in policies" :key="p.id" :data-testid="`policy-row-${p.id}`">
                <td>{{ instanceLabel(p.instance_id) }}</td>
                <td><code>{{ p.cron_expr }}</code></td>
                <td>{{ p.timezone }}</td>
                <td class="cp-num">保留最近 {{ p.retain_count }} 份 / {{ p.retain_days }} 天</td>
                <td>
                  <span :class="p.enabled ? 'cp-badge cp-badge-success' : 'cp-badge'">
                    {{ p.enabled ? '已启用' : '已暂停' }}
                  </span>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <button type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly" :data-testid="`edit-policy-${p.id}`" @click="openEditPolicy(p)">
                      编辑
                    </button>
                    <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="isReadonly" :data-testid="`delete-policy-${p.id}`" @click="promptDeletePolicy(p)">
                      删除
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards" style="padding: 12px;">
          <article v-for="p in policies" :key="p.id" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ instanceLabel(p.instance_id) }}</strong>
              <span :class="p.enabled ? 'cp-badge cp-badge-success' : 'cp-badge'">{{ p.enabled ? '已启用' : '已暂停' }}</span>
            </div>
            <div class="cp-field-help">Cron: <code>{{ p.cron_expr }}</code> ({{ p.timezone }}) · 保留 {{ p.retain_count }} 份 / {{ p.retain_days }} 天</div>
            <div class="cp-row-actions">
              <button type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly" @click="openEditPolicy(p)">编辑</button>
              <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="isReadonly" @click="promptDeletePolicy(p)">删除</button>
            </div>
          </article>
        </div>
      </section>
    </template>

    <!-- Create Snapshot Modal -->
    <ComputeModal :open="createSnapOpen" title="创建手动快照" @close="createSnapOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleCreateSnapshot">
        <div class="cp-field-group">
          <label for="snap-inst">目标实例</label>
          <select id="snap-inst" v-model="createSnapForm.instance_id" class="cp-select" required data-testid="snap-inst-select">
            <option v-for="i in instances" :key="i.id" :value="i.id">{{ i.alias }} ({{ i.region }})</option>
          </select>
        </div>
        <div class="cp-field-group">
          <label for="snap-name">快照名称</label>
          <input id="snap-name" v-model="createSnapForm.name" type="text" class="cp-input" required placeholder="例如 manual-backup-01" data-testid="snap-name-input" />
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="createSnapOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="createSnapBusy" data-testid="snap-submit-btn">确认创建</button>
        </div>
      </form>
    </ComputeModal>

    <!-- Restore Snapshot Modal -->
    <ComputeModal
      :open="restoreOpen"
      :title="`从快照恢复到新实例：${restoreTarget?.name || ''}`"
      @close="restoreOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="handleRestoreSnapshot" data-testid="restore-snapshot-form">
        <div class="cp-notice-box cp-notice-warning">
          <strong>恢复确认说明：</strong> 仅限当前归属人恢复，禁止跨用户恢复；提交将校验并预留实例配额与月度预算，创建后新实例仍在 AWS 持续计费。
        </div>
        <div class="cp-field-group">
          <label for="restore-prefix">新实例名称前缀</label>
          <input id="restore-prefix" v-model="restoreForm.name_prefix" type="text" class="cp-input" required data-testid="restore-prefix-input" />
        </div>
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="restore-bundle">目标套餐</label>
            <select id="restore-bundle" v-model="restoreForm.bundle_id" class="cp-select" required>
              <option v-for="b in bundles" :key="b.bundle_id" :value="b.bundle_id">{{ b.name }}</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="restore-ip-type">网络协议栈</label>
            <select id="restore-ip-type" v-model="restoreForm.ip_address_type" class="cp-select">
              <option value="dualstack">dualstack</option>
              <option value="ipv4">ipv4</option>
              <option value="ipv6">ipv6</option>
            </select>
          </div>
        </div>
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="restore-az">可用区（可选）</label>
            <input id="restore-az" v-model="restoreForm.availability_zone" type="text" class="cp-input" placeholder="留空自动选择" />
          </div>
          <div class="cp-field-group">
            <label for="restore-ssh">SSH 密钥（可选）</label>
            <select id="restore-ssh" v-model="restoreForm.ssh_key_id" class="cp-select">
              <option value="">默认 / 不指定</option>
              <option v-for="k in sshKeys" :key="k.id" :value="k.id">{{ k.name }} ({{ k.region }})</option>
            </select>
          </div>
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="restoreOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="restoreBusy" data-testid="restore-submit-btn">
            {{ restoreBusy ? '恢复提交中…' : '确认恢复到新实例' }}
          </button>
        </div>
      </form>
    </ComputeModal>

    <!-- Create / Edit Snapshot Policy Modal -->
    <ComputeModal :open="policyModalOpen" :title="policyModalMode === 'create' ? '新建定时快照策略' : '编辑定时快照策略'" @close="policyModalOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleSavePolicy">
        <div class="cp-field-group">
          <label for="pol-inst">目标实例</label>
          <select id="pol-inst" v-model="policyForm.instance_id" class="cp-select" required data-testid="policy-inst-select">
            <option v-for="i in instances" :key="i.id" :value="i.id">{{ i.alias }} ({{ i.region }})</option>
          </select>
        </div>
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="pol-cron">Cron 表达式</label>
            <input id="pol-cron" v-model="policyForm.cron_expr" type="text" class="cp-input" required data-testid="policy-cron-input" />
          </div>
          <div class="cp-field-group">
            <label for="pol-tz">时区</label>
            <input id="pol-tz" v-model="policyForm.timezone" type="text" class="cp-input" required />
          </div>
        </div>
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="pol-count">保留份数</label>
            <input id="pol-count" v-model.number="policyForm.retain_count" type="number" min="1" max="100" class="cp-input" required />
          </div>
          <div class="cp-field-group">
            <label for="pol-days">保留天数</label>
            <input id="pol-days" v-model.number="policyForm.retain_days" type="number" min="1" max="3650" class="cp-input" required />
          </div>
        </div>
        <label class="cp-check-label">
          <input v-model="policyForm.enabled" type="checkbox" />
          <span>启用该定时快照策略</span>
        </label>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="policyModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="policyBusy" data-testid="policy-submit-btn">保存策略</button>
        </div>
      </form>
    </ComputeModal>

    <!-- Delete Confirm Modal -->
    <ConfirmDangerModal
      :open="deleteOpen"
      mode="high_risk"
      :title="deleteKind === 'snapshot' ? '删除实例快照' : '删除定时快照策略'"
      :resource-name="deleteKind === 'snapshot' ? (deleteSnapTarget?.name || '') : (deletePolicyTarget?.id || '')"
      :requires-reauth="false"
      :require-confirm-text="false"
      :impact-summary="
        deleteKind === 'snapshot'
          ? '删除快照将永久移除该云端备份镜像并停止其后续存储计费，无法恢复。'
          : '删除策略后将不再自动创建新快照，但已存在的历史快照仍会保留并继续计费。'
      "
      :loading="deleteBusy"
      @close="deleteOpen = false"
      @confirm="confirmDelete"
    />
  </div>
</template>
