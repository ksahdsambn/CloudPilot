<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import AutomationModal from '../components/AutomationModal.vue'
import AutomationSubnav from '../components/AutomationSubnav.vue'
import { automationApi } from '../api'
import '../automation.css'
import {
  formatUtcDateTime,
  fromDatetimeLocalValue,
  LOCK_PRIORITY_TIERS,
  LOCK_TYPE_LABELS,
} from '../helpers'

const auth = useAuthStore()

const loading = ref(true)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const locks = ref<ApiSchemas['MaintenanceLock'][]>([])
const instances = ref<ApiSchemas['InstanceSummary'][]>([])
const typeFilter = ref<'all' | 'manual_stop' | 'maintenance'>('all')
const activeFilter = ref<'all' | 'active' | 'released'>('all')
const searchText = ref('')

const isReadonly = computed(() => auth.isReadonly.value)
const isAdmin = computed(() => auth.isSuperAdmin.value)
const canWrite = computed(() => !isReadonly.value && Boolean(auth.state.user))

const formOpen = ref(false)
const formBusy = ref(false)
const formError = ref('')
const form = reactive({
  instance_id: '',
  lock_type: 'maintenance' as 'manual_stop' | 'maintenance',
  reason: '',
  expires_at_local: '',
})

const instanceById = computed(() => {
  const map = new Map<string, ApiSchemas['InstanceSummary']>()
  for (const inst of instances.value) {
    map.set(inst.id, inst)
  }
  return map
})

const filteredLocks = computed(() => {
  const q = searchText.value.trim().toLowerCase()
  return locks.value.filter((l) => {
    if (typeFilter.value !== 'all' && l.lock_type !== typeFilter.value) return false
    if (activeFilter.value === 'active' && !l.active) return false
    if (activeFilter.value === 'released' && l.active) return false
    if (q) {
      const alias = instanceById.value.get(l.instance_id)?.alias ?? ''
      const hay = `${l.id} ${l.instance_id} ${alias} ${l.reason}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
})

async function loadData() {
  loading.value = true
  localError.value = null
  try {
    const [lockRes, instRes] = await Promise.all([
      automationApi.listMaintenanceLocks({ limit: 100 }),
      automationApi.listInstances({ limit: 100 }).catch(() => ({
        items: [] as ApiSchemas['InstanceSummary'][],
      })),
    ])
    locks.value = lockRes.items
    instances.value = instRes.items
    updatedAt.value = new Date().toISOString()
    auth.markDataFresh(updatedAt.value)
  } catch (err) {
    localError.value =
      err instanceof ApiError
        ? err
        : new ApiError({
            status: 500,
            code: 'LOAD_LOCKS_FAILED',
            message: '加载人工停机与维护锁失败',
            requestId: '',
            retryable: true,
          })
  } finally {
    loading.value = false
  }
}

function openCreateModal() {
  formError.value = ''
  form.instance_id = instances.value[0]?.id || ''
  form.lock_type = 'maintenance'
  form.reason = ''
  form.expires_at_local = ''
  formOpen.value = true
}

async function submitLock() {
  formError.value = ''
  if (!form.instance_id.trim()) {
    formError.value = '请选择或输入目标实例 ID'
    return
  }
  const reason = form.reason.trim()
  if (reason.length < 1 || reason.length > 500) {
    formError.value = '锁定原因需在 1 ~ 500 字符之间'
    return
  }
  const expiresAtIso = form.expires_at_local.trim()
    ? fromDatetimeLocalValue(form.expires_at_local)
    : null
  if (form.expires_at_local.trim() && !expiresAtIso) {
    formError.value = '失效时间格式无效'
    return
  }

  formBusy.value = true
  localError.value = null
  try {
    await automationApi.createMaintenanceLock({
      instance_id: form.instance_id.trim(),
      lock_type: form.lock_type,
      reason,
      expires_at: expiresAtIso,
    })
    notice.value = `已对实例 ${form.instance_id.trim()} 施加${LOCK_TYPE_LABELS[form.lock_type]}`
    formOpen.value = false
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  } finally {
    formBusy.value = false
  }
}

async function releaseLock(item: ApiSchemas['MaintenanceLock']) {
  if (!canReleaseLock(item)) return
  localError.value = null
  try {
    await automationApi.releaseMaintenanceLock(item.id)
    notice.value = `已解除锁 ${item.id}（实例 ${item.instance_id}）`
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

function canReleaseLock(item: ApiSchemas['MaintenanceLock']): boolean {
  if (!canWrite.value || !item.active) return false
  if (isAdmin.value) return true
  if (item.created_by && auth.state.user?.id && item.created_by !== auth.state.user.id) {
    return false
  }
  return true
}

function releaseGuardReason(item: ApiSchemas['MaintenanceLock']): string | undefined {
  if (!canWrite.value) return undefined
  if (!item.active) return '该锁已处于解除状态'
  if (!isAdmin.value && item.created_by && auth.state.user?.id && item.created_by !== auth.state.user.id) {
    return '解除受限：非本人施加的管理员/他人锁定，仅超级管理员或锁创建者可解除'
  }
  return undefined
}

function blockedActionsForLock(lockType: ApiSchemas['MaintenanceLock']['lock_type']): string[] {
  if (lockType === 'maintenance') {
    return ['定时开机 (start)', '自动换 IP (rotate_ip)', '周期调度变更']
  }
  return ['定时开机 (start)', '自动换 IP (rotate_ip)']
}

const activeMaintenanceCount = computed(
  () => locks.value.filter((l) => l.active && l.lock_type === 'maintenance').length,
)
const activeManualStopCount = computed(
  () => locks.value.filter((l) => l.active && l.lock_type === 'manual_stop').length,
)
const hasActiveFilters = computed(
  () => searchText.value.trim() !== '' || typeFilter.value !== 'all' || activeFilter.value !== 'all',
)

function clearFilters() {
  searchText.value = ''
  typeFilter.value = 'all'
  activeFilter.value = 'all'
}

function formatInstance(id: string): string {
  const inst = instanceById.value.get(id)
  return inst ? `${inst.alias} (${inst.region})` : id
}

onMounted(() => {
  void loadData()
})
</script>

<template>
  <section class="cp-page cp-auto-page" data-testid="locks-view">
    <PageHeader
      title="人工停机与维护锁"
      :count="locks.length"
      count-label="锁记录总数"
      :subtitle="`设定与显式解除人工停机锁（manual_stop）及维护锁（maintenance），拦截定时开机与自动换 IP。${isAdmin ? '（管理员可管理全量实例锁；普通用户不可解除管理员锁）' : '（仅管理本人名下实例锁）'}`"
    >
      <template #actions>
        <button
          type="button"
          class="cp-btn"
          data-testid="refresh-locks-btn"
          :disabled="loading"
          :aria-busy="loading"
          @click="loadData"
        >
          <CpIcon name="refresh" :size="16" />
          <span>刷新</span>
        </button>
        <DisabledActionHint
          id="create-lock-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, title, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-primary"
              data-testid="open-create-lock-btn"
              :disabled="disabled"
              :aria-describedby="describedBy"
              :title="title"
              @click="openCreateModal"
            >
              <CpIcon name="lock" :size="16" />
              <span>施加停机/维护锁</span>
            </button>
          </template>
        </DisabledActionHint>
      </template>
    </PageHeader>

    <AutomationSubnav />

    <ErrorBanner :error="localError" allow-retry :retrying="loading" @dismiss="localError = null" @retry="loadData" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="locks-notice">
      {{ notice }}
    </div>

    <!-- Distinction cards: Maintenance Lock vs Manual Stop Lock -->
    <div class="cp-grid-2" data-testid="lock-types-distinction">
      <div class="cp-card-compact">
        <div style="display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 8px">
          <div style="display: inline-flex; align-items: center; gap: 8px">
            <CpIcon name="shield" :size="20" />
            <strong>维护锁（maintenance）</strong>
          </div>
          <span class="cp-badge cp-badge-primary cp-num">生效中 {{ activeMaintenanceCount }}</span>
        </div>
        <p class="cp-field-help" style="margin: 0">
          用于内核升级、磁盘维护或计划停服窗口；阻断定时开机、自动换 IP 与周期调度变更，建议配置 <code class="cp-mono">expires_at</code> 自动失效时间。
        </p>
      </div>

      <div class="cp-card-compact">
        <div style="display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 8px">
          <div style="display: inline-flex; align-items: center; gap: 8px">
            <CpIcon name="lock" :size="20" />
            <strong>人工停机锁（manual_stop）</strong>
          </div>
          <span class="cp-badge cp-badge-warning cp-num">生效中 {{ activeManualStopCount }}</span>
        </div>
        <p class="cp-field-help" style="margin: 0">
          用于人工主动停机保护，防止定时策略或换 IP 任务自动拉起实例；未设失效时间时永久有效直至权限允许的操作者显式解除。
        </p>
      </div>
    </div>

    <!-- 5-tier priority matrix -->
    <div class="cp-card" data-testid="lock-priority-card">
      <h2 style="margin: 0 0 8px; font-size: 16px">5 级动作与锁优先级说明（JOB-02 / NET-03）</h2>
      <p class="cp-field-help" style="margin-bottom: 10px">
        高优先级锁恒覆盖低优先级自动化策略；未设置 <code class="cp-mono">expires_at</code> 的人工锁永不自动过期，需显式解除。
      </p>
      <ol class="cp-tier-list">
        <li v-for="t in LOCK_PRIORITY_TIERS" :key="t.tier" class="cp-tier-item">
          <strong>{{ t.title }}</strong>
          <div class="cp-field-help">{{ t.detail }}</div>
        </li>
      </ol>
    </div>

    <div class="cp-card">
      <div class="cp-filter-bar">
        <div class="cp-filter-item">
          <label for="lock-search">搜索实例 / 原因 / ID</label>
          <input id="lock-search" v-model="searchText" type="search" class="cp-input" placeholder="搜索锁定记录…" />
        </div>
        <div class="cp-filter-item">
          <label for="lock-type-filter">锁类型</label>
          <select id="lock-type-filter" v-model="typeFilter" class="cp-select" data-testid="locks-type-filter">
            <option value="all">全部类型</option>
            <option value="manual_stop">人工停机锁 (manual_stop)</option>
            <option value="maintenance">维护锁 (maintenance)</option>
          </select>
        </div>
        <div class="cp-filter-item">
          <label for="lock-active-filter">状态</label>
          <select id="lock-active-filter" v-model="activeFilter" class="cp-select">
            <option value="all">全部</option>
            <option value="active">生效中</option>
            <option value="released">已解除</option>
          </select>
        </div>
        <div v-if="hasActiveFilters" style="display: flex; align-items: flex-end">
          <button type="button" class="cp-btn cp-btn-ghost" @click="clearFilters">清除筛选</button>
        </div>
      </div>
    </div>

    <div v-if="loading" class="cp-skeleton-card" aria-busy="true" aria-label="正在加载人工停机与维护锁">
      <div class="cp-skeleton-line" style="width: 44%" />
      <div class="cp-skeleton-row" />
      <div class="cp-skeleton-row" />
    </div>

    <EmptyState
      v-else-if="filteredLocks.length === 0"
      icon="lock"
      :title="locks.length === 0 ? '暂无人工停机锁或维护锁记录' : '暂无匹配的锁定记录'"
      :description="
        locks.length === 0
          ? '当需要对实例进行维护或阻止自动开机/换 IP 时，可点击右上角施加停机锁或维护锁。'
          : '请调整锁类型、状态或搜索条件。'
      "
      data-testid="locks-empty"
    >
      <template #actions>
        <button v-if="hasActiveFilters" type="button" class="cp-btn" @click="clearFilters">清除筛选</button>
        <button
          v-else-if="canWrite"
          type="button"
          class="cp-btn cp-btn-primary"
          @click="openCreateModal"
        >
          <CpIcon name="lock" :size="16" />
          <span>施加停机/维护锁</span>
        </button>
      </template>
    </EmptyState>

    <template v-else>
      <div class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table" data-testid="locks-table">
            <thead>
              <tr>
                <th>锁 ID / 实例</th>
                <th>锁类型</th>
                <th>阻断动作</th>
                <th>原因与解除权限</th>
                <th>失效时间（UTC）</th>
                <th>状态与创建时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in filteredLocks" :key="item.id" :data-testid="`lock-row-${item.id}`">
                <td>
                  <div><strong>{{ formatInstance(item.instance_id) }}</strong></div>
                  <div class="cp-field-help"><code class="cp-mono">{{ item.id }}</code></div>
                </td>
                <td>
                  <span
                    class="cp-badge"
                    :class="item.lock_type === 'maintenance' ? 'cp-badge-primary' : 'cp-badge-warning'"
                    :data-testid="`lock-type-badge-${item.id}`"
                  >
                    <CpIcon :name="item.lock_type === 'maintenance' ? 'shield' : 'lock'" :size="13" />
                    <span>{{ LOCK_TYPE_LABELS[item.lock_type] }}</span>
                  </span>
                </td>
                <td>
                  <div class="cp-chip-list">
                    <span v-for="act in blockedActionsForLock(item.lock_type)" :key="act" class="cp-badge">
                      {{ act }}
                    </span>
                  </div>
                </td>
                <td>
                  <div>{{ item.reason }}</div>
                  <div v-if="item.created_by" class="cp-field-help">创建者：<code class="cp-mono">{{ item.created_by }}</code></div>
                </td>
                <td>
                  <span v-if="item.expires_at" class="cp-num">{{ formatUtcDateTime(item.expires_at) }}</span>
                  <span v-else class="cp-field-help">永不过期（需显式解除）</span>
                </td>
                <td>
                  <span class="cp-badge" :class="item.active ? 'cp-badge-danger' : 'cp-badge-success'">
                    <span class="cp-status-dot" :class="item.active ? 'cp-status-dot--danger' : 'cp-status-dot--success'" aria-hidden="true" />
                    {{ item.active ? '生效中' : '已解除' }}
                  </span>
                  <div class="cp-field-help cp-num">{{ formatUtcDateTime(item.created_at) }}</div>
                </td>
                <td>
                  <DisabledActionHint
                    :id="`release-lock-${item.id}`"
                    :disabled="!canReleaseLock(item)"
                    :reason-code="!canWrite ? 'READONLY_OR_INSUFFICIENT_SCOPE' : undefined"
                    :reason="releaseGuardReason(item)"
                  >
                    <template #default="{ describedBy, title, disabled }">
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm"
                        :data-testid="`release-lock-${item.id}`"
                        :disabled="disabled"
                        :aria-describedby="describedBy"
                        :title="title"
                        @click="releaseLock(item)"
                      >
                        解除锁定
                      </button>
                    </template>
                  </DisabledActionHint>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="cp-mobile-cards" data-testid="locks-mobile-cards">
        <article v-for="item in filteredLocks" :key="item.id" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong>{{ formatInstance(item.instance_id) }}</strong>
            <span class="cp-badge" :class="item.active ? 'cp-badge-danger' : 'cp-badge-success'">
              {{ item.active ? '生效中' : '已解除' }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">锁类型</span>
            <span class="cp-badge" :class="item.lock_type === 'maintenance' ? 'cp-badge-primary' : 'cp-badge-warning'">
              {{ LOCK_TYPE_LABELS[item.lock_type] }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">阻断动作</span>
            <span>{{ blockedActionsForLock(item.lock_type).join('、') }}</span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">原因</span>
            <span>{{ item.reason }}</span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">失效时间</span>
            <span class="cp-num">{{ item.expires_at ? formatUtcDateTime(item.expires_at) : '永不过期' }}</span>
          </div>
          <div class="cp-row-actions">
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="!canReleaseLock(item)"
              :title="releaseGuardReason(item)"
              @click="releaseLock(item)"
            >
              解除锁定
            </button>
          </div>
        </article>
      </div>
    </template>

    <AutomationModal :open="formOpen" title="施加人工停机锁或维护锁" @close="formOpen = false">
      <form class="cp-form-stack" @submit.prevent="submitLock">
        <div v-if="formError" class="cp-notice-box cp-notice-danger" role="alert">{{ formError }}</div>

        <div class="cp-field-group">
          <label for="lock-instance">目标实例</label>
          <select v-if="instances.length > 0" id="lock-instance" v-model="form.instance_id" class="cp-select">
            <option v-for="inst in instances" :key="inst.id" :value="inst.id">
              {{ inst.alias }} ({{ inst.region }} · {{ inst.id }})
            </option>
          </select>
          <input v-model="form.instance_id" type="text" class="cp-input" placeholder="实例 ID" data-testid="lock-instance-input" />
        </div>

        <div class="cp-field-group">
          <label for="lock-type">锁类型</label>
          <select id="lock-type" v-model="form.lock_type" class="cp-select" data-testid="lock-type-select">
            <option value="maintenance">维护锁（maintenance）</option>
            <option value="manual_stop">人工停机锁（manual_stop）</option>
          </select>
        </div>

        <div class="cp-field-group">
          <label for="lock-reason">锁定原因</label>
          <textarea id="lock-reason" v-model="form.reason" rows="2" class="cp-textarea" required data-testid="lock-reason-input" />
        </div>

        <div class="cp-field-group">
          <label for="lock-expires">自动失效时间（可选）</label>
          <input id="lock-expires" v-model="form.expires_at_local" type="datetime-local" class="cp-input" />
          <p class="cp-field-help">留空表示永久有效直至手动解除。</p>
        </div>

        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="formOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" data-testid="lock-submit-btn" :disabled="formBusy">
            {{ formBusy ? '提交中…' : '确认锁定' }}
          </button>
        </div>
      </form>
    </AutomationModal>
  </section>
</template>
