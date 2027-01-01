<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { markDataFresh, useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import ComputeModal from '../components/ComputeModal.vue'
import { acquireComputeConfirmationToken, computeApi } from '../api'
import '../compute.css'

const auth = useAuthStore()
const isReadonly = computed(() => auth.isReadonly.value)

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const updatedAt = ref<string | null>(null)

const disks = ref<ApiSchemas['DiskItem'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta']>({
  limit: 50,
  next_cursor: null,
  has_more: false,
  total_count: 0,
  sort_by: 'id',
  sort_dir: 'asc',
})
const cursorHistory = ref<string[]>([])
const currentCursor = ref<string | undefined>(undefined)

const instances = ref<ApiSchemas['InstanceSummary'][]>([])

// Attach modal
const attachOpen = ref(false)
const attachTargetDisk = ref<ApiSchemas['DiskItem'] | null>(null)
const attachInstanceId = ref('')
const attachBusy = ref(false)

// Danger modal (detach or delete)
const dangerOpen = ref(false)
const dangerAction = ref<'detach' | 'delete'>('detach')
const dangerTargetDisk = ref<ApiSchemas['DiskItem'] | null>(null)
const dangerBusy = ref(false)

const orphanDisks = computed(() =>
  disks.value.filter((d) => !d.is_system_disk && !d.attached_instance_id),
)

const sameRegionInstancesForDisk = computed(() => {
  if (!attachTargetDisk.value) return instances.value
  return instances.value.filter((i) => i.region === attachTargetDisk.value?.region)
})

function instanceLabel(id?: string | null): string {
  if (!id) return '未挂载（孤立磁盘）'
  const inst = instances.value.find((i) => i.id === id)
  return inst ? `${inst.alias} (${inst.region})` : id
}

async function loadAll(cursor?: string, isManualRefresh = false) {
  if (isManualRefresh) refreshing.value = true
  else loading.value = true
  localError.value = null
  try {
    const [diskRes, instRes] = await Promise.all([
      computeApi.listDisks({ limit: 50, cursor, sort_by: 'id', sort_dir: 'asc' }),
      computeApi.listInstances({ limit: 100 }).catch(() => ({ items: [] })),
    ])
    disks.value = diskRes.items
    pagination.value = diskRes.pagination
    currentCursor.value = cursor
    instances.value = instRes.items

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

function openAttachModal(disk: ApiSchemas['DiskItem']) {
  attachTargetDisk.value = disk
  const candidates = instances.value.filter((i) => i.region === disk.region)
  attachInstanceId.value = candidates[0]?.id || ''
  attachOpen.value = true
}

async function submitAttach() {
  if (!attachTargetDisk.value || !attachInstanceId.value || isReadonly.value) return
  attachBusy.value = true
  localError.value = null
  try {
    const res = await computeApi.attachDisk(attachTargetDisk.value.id, attachInstanceId.value)
    attachOpen.value = false
    notice.value = `已提交磁盘「${attachTargetDisk.value.name}」挂载任务（Job: ${res.job_id || 'accepted'}）。`
    await loadAll(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    attachBusy.value = false
  }
}

function promptDetach(disk: ApiSchemas['DiskItem']) {
  dangerAction.value = 'detach'
  dangerTargetDisk.value = disk
  dangerOpen.value = true
}

function promptDelete(disk: ApiSchemas['DiskItem']) {
  dangerAction.value = 'delete'
  dangerTargetDisk.value = disk
  dangerOpen.value = true
}

async function handleDangerConfirm() {
  if (!dangerTargetDisk.value || isReadonly.value) return
  const disk = dangerTargetDisk.value
  dangerBusy.value = true
  localError.value = null
  try {
    if (dangerAction.value === 'detach') {
      const res = await computeApi.detachDisk(disk.id)
      dangerOpen.value = false
      notice.value = `已提交卸载磁盘「${disk.name}」任务（Job: ${res.job_id || 'accepted'}）。卸载后若不再保留数据请及时删除，避免孤立存储费用。`
    } else {
      const token = await acquireComputeConfirmationToken({
        action: 'disk.delete',
        actionLabel: `永久删除磁盘「${disk.name}」(${disk.size_gb} GB)`,
        resources: [
          {
            resource_type: 'instance',
            resource_id: disk.id,
            generation: 1,
          },
        ],
        params: { action: 'disk.delete', target: disk.id, params: { force_detach: false } },
      })
      if (!token) {
        dangerBusy.value = false
        return
      }
      const res = await computeApi.deleteDisk(disk.id, token)
      dangerOpen.value = false
      notice.value = `已提交永久删除磁盘「${disk.name}」任务（Job: ${res.job_id || 'accepted'}）。`
    }
    await loadAll(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    dangerBusy.value = false
  }
}

async function goNextPage() {
  if (!pagination.value.has_more || !pagination.value.next_cursor) return
  cursorHistory.value.push(currentCursor.value || '')
  await loadAll(pagination.value.next_cursor, true)
}

async function goPrevPage() {
  if (cursorHistory.value.length === 0) return
  const prev = cursorHistory.value.pop()
  await loadAll(prev || undefined, true)
}

onMounted(() => {
  void loadAll()
})
</script>

<template>
  <div class="cp-compute-page" data-testid="disks-view">
    <header class="cp-compute-header">
      <div class="cp-compute-title-group">
        <h1>关联磁盘管理</h1>
        <p class="cp-compute-subtitle">
          区分系统盘与附加数据盘；支持挂载到同可用区授权实例、卸载与删除孤立磁盘（删除需 5 分钟重认证与确认凭证）。
        </p>
      </div>
      <div class="cp-compute-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="磁盘清单" />
        <button type="button" class="cp-btn cp-btn-sm" :disabled="refreshing" @click="loadAll(currentCursor, true)">
          {{ refreshing ? '刷新中…' : '↻ 刷新' }}
        </button>
        <RouterLink to="/instances/create" class="cp-btn cp-btn-sm">
          通过创建实例配置系统盘 →
        </RouterLink>
      </div>
    </header>

    <ErrorBanner :error="localError" :allow-retry="Boolean(localError?.retryable)" @retry="loadAll(currentCursor, true)" @dismiss="localError = null" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="disks-notice">
      {{ notice }}
    </div>

    <div
      v-if="orphanDisks.length > 0"
      class="cp-notice-box cp-notice-warning"
      role="note"
      data-testid="orphan-disks-banner"
    >
      <strong>孤立未挂载磁盘费用提醒：</strong> 当前有 <strong>{{ orphanDisks.length }}</strong> 块附加磁盘处于未挂载状态，AWS Lightsail 会继续按容量（GB/月）收取存储费；如需释放费用请核对数据后删除。
    </div>

    <section class="cp-card" aria-label="磁盘列表">
      <div v-if="loading" class="cp-loading-box" role="status">正在加载磁盘列表…</div>
      <div v-else-if="disks.length === 0" class="cp-empty-state" data-testid="disks-empty">
        暂无关联磁盘记录。
      </div>
      <template v-else>
        <div class="cp-table-wrap">
          <table class="cp-table" data-testid="disks-table">
            <thead>
              <tr>
                <th>磁盘名称</th>
                <th>类型 / 区域</th>
                <th>容量 / 状态</th>
                <th>挂载实例 / 孤立提示</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="d in disks" :key="d.id" :data-testid="`disk-row-${d.id}`">
                <td>
                  <strong>{{ d.name }}</strong>
                  <div class="cp-field-help"><code>{{ d.id }}</code></div>
                </td>
                <td>
                  <span :class="d.is_system_disk ? 'cp-badge cp-badge-primary' : 'cp-badge'">
                    {{ d.is_system_disk ? '系统盘' : '附加数据盘' }}
                  </span>
                  <div class="cp-field-help">{{ d.region }}</div>
                </td>
                <td>
                  <div>{{ d.size_gb }} GB</div>
                  <div class="cp-field-help">{{ d.state }}</div>
                </td>
                <td>
                  <div>{{ instanceLabel(d.attached_instance_id) }}</div>
                  <span
                    v-if="!d.is_system_disk && !d.attached_instance_id"
                    class="cp-badge cp-badge-warning"
                    style="margin-top: 4px;"
                  >
                    孤立磁盘（持续按 GB 计费）
                  </span>
                </td>
                <td>
                  <DisabledActionHint
                    :id="`disk-action-hint-${d.id}`"
                    :disabled="isReadonly"
                    reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                  >
                    <template #default="{ describedBy, disabled }">
                      <div class="cp-row-actions" :aria-describedby="describedBy">
                        <button
                          v-if="!d.is_system_disk && !d.attached_instance_id"
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-primary"
                          :disabled="disabled"
                          :data-testid="`attach-disk-${d.id}`"
                          @click="openAttachModal(d)"
                        >
                          挂载到实例
                        </button>
                        <button
                          v-if="!d.is_system_disk && d.attached_instance_id"
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-warning"
                          :disabled="disabled"
                          :data-testid="`detach-disk-${d.id}`"
                          @click="promptDetach(d)"
                        >
                          卸载
                        </button>
                        <button
                          v-if="!d.is_system_disk"
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-danger"
                          :disabled="disabled || Boolean(d.attached_instance_id)"
                          :title="d.attached_instance_id ? '请先卸载后再删除磁盘' : undefined"
                          :data-testid="`delete-disk-${d.id}`"
                          @click="promptDelete(d)"
                        >
                          永久删除磁盘
                        </button>
                        <span v-else class="cp-field-help">随实例生命周期管理</span>
                      </div>
                    </template>
                  </DisabledActionHint>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards">
          <article v-for="d in disks" :key="d.id" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ d.name }} ({{ d.size_gb }} GB)</strong>
              <span :class="d.is_system_disk ? 'cp-badge cp-badge-primary' : 'cp-badge'">
                {{ d.is_system_disk ? '系统盘' : '附加盘' }}
              </span>
            </div>
            <div class="cp-field-help">{{ d.region }} · {{ instanceLabel(d.attached_instance_id) }}</div>
            <div v-if="!d.is_system_disk" class="cp-row-actions">
              <button v-if="!d.attached_instance_id" type="button" class="cp-btn cp-btn-sm cp-btn-primary" :disabled="isReadonly" @click="openAttachModal(d)">挂载</button>
              <button v-if="d.attached_instance_id" type="button" class="cp-btn cp-btn-sm cp-btn-warning" :disabled="isReadonly" @click="promptDetach(d)">卸载</button>
              <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="isReadonly || Boolean(d.attached_instance_id)" @click="promptDelete(d)">删除</button>
            </div>
          </article>
        </div>

        <div class="cp-pagination-bar">
          <span class="cp-field-help">当前 {{ disks.length }} 块磁盘</span>
          <div class="cp-row-actions">
            <button type="button" class="cp-btn cp-btn-sm" :disabled="cursorHistory.length === 0" @click="goPrevPage">上一页</button>
            <button type="button" class="cp-btn cp-btn-sm" :disabled="!pagination.has_more" @click="goNextPage">下一页</button>
          </div>
        </div>
      </template>
    </section>

    <!-- Attach Disk Modal -->
    <ComputeModal :open="attachOpen" :title="`挂载磁盘：${attachTargetDisk?.name || ''}`" @close="attachOpen = false">
      <form class="cp-form-stack" @submit.prevent="submitAttach">
        <div class="cp-notice-box cp-notice-primary">
          磁盘必须挂载到同一区域及相同可用区（AZ）的授权实例。
        </div>
        <div class="cp-field-group">
          <label for="disk-attach-inst">选择目标实例</label>
          <select id="disk-attach-inst" v-model="attachInstanceId" class="cp-select" required data-testid="disk-attach-instance-select">
            <option v-for="i in sameRegionInstancesForDisk" :key="i.id" :value="i.id">{{ i.alias }} ({{ i.availability_zone }})</option>
          </select>
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="attachOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="attachBusy" data-testid="disk-attach-submit-btn">确认挂载</button>
        </div>
      </form>
    </ComputeModal>

    <!-- ConfirmDangerModal for Detach / Delete -->
    <ConfirmDangerModal
      v-if="dangerTargetDisk"
      :open="dangerOpen"
      mode="high_risk"
      :title="dangerAction === 'detach' ? '卸载附加磁盘' : '永久删除磁盘（不可逆）'"
      :resource-name="`${dangerTargetDisk.name} (${dangerTargetDisk.size_gb} GB)`"
      :requires-reauth="dangerAction === 'delete'"
      :require-confirm-text="dangerAction === 'delete'"
      :expected-confirm-text="dangerTargetDisk.name"
      :impact-summary="
        dangerAction === 'detach'
          ? '卸载前请确保操作系统内已 umount，否则可能导致文件系统损坏；卸载后磁盘将变为孤立状态。'
          : '删除磁盘将永久销毁块存储中的全部数据，操作不可恢复！'
      "
      :billing-notice="
        dangerAction === 'detach'
          ? '未挂载的孤立磁盘仍持续按 GB/月产生 AWS 存储费用。'
          : '删除磁盘后将停止该块存储的按月计费。'
      "
      :loading="dangerBusy"
      @close="dangerOpen = false"
      @request-reauth="auth.openReauthModal('完成安全重认证以永久删除磁盘')"
      @confirm="handleDangerConfirm"
    />
  </div>
</template>

