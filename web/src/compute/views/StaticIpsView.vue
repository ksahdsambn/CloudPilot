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
import { acquireComputeConfirmationToken, computeApi } from '../api'
import { COMMON_LIGHTSAIL_REGIONS, copyToClipboard, formatUtcDateTime } from '../helpers'
import '../compute.css'

const auth = useAuthStore()
const isReadonly = computed(() => auth.isReadonly.value)
const canWrite = computed(() => auth.canAccess(['super_admin', 'member']))

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const updatedAt = ref<string | null>(null)

const staticIps = ref<ApiSchemas['StaticIpItem'][]>([])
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
const instances = ref<ApiSchemas['InstanceSummary'][]>([])

// Allocate modal
const allocOpen = ref(false)
const allocBusy = ref(false)
const allocForm = reactive({
  account_id: '',
  region: 'ap-southeast-1',
  name: '',
  attach_instance_id: '',
})

// Attach / Migrate modal
const targetModalOpen = ref(false)
const targetModalMode = ref<'attach' | 'migrate'>('attach')
const targetStaticIp = ref<ApiSchemas['StaticIpItem'] | null>(null)
const targetInstanceId = ref('')
const targetBusy = ref(false)

// Danger confirm modal (detach or release)
const dangerOpen = ref(false)
const dangerAction = ref<'detach' | 'release'>('detach')
const dangerTarget = ref<ApiSchemas['StaticIpItem'] | null>(null)
const dangerBusy = ref(false)

const currentPageNumber = computed(() => cursorHistory.value.length + 1)

const idleIps = computed(() =>
  staticIps.value.filter((ip) => !ip.is_attached || ip.idle_cost_warning),
)

const sameRegionInstancesForTarget = computed(() => {
  if (!targetStaticIp.value) return instances.value
  return instances.value.filter((i) => i.region === targetStaticIp.value?.region)
})

const sameRegionInstancesForAlloc = computed(() =>
  instances.value.filter(
    (i) =>
      (!allocForm.account_id || i.account_id === allocForm.account_id) &&
      (!allocForm.region || i.region === allocForm.region),
  ),
)

function instanceLabel(id?: string | null): string {
  if (!id) return '未绑定（闲置中）'
  const inst = instances.value.find((i) => i.id === id)
  return inst ? `${inst.alias} (${inst.region})` : id
}

async function loadAll(cursor?: string, isManualRefresh = false) {
  if (isManualRefresh) refreshing.value = true
  else loading.value = true
  localError.value = null
  try {
    const [ipRes, accRes, instRes] = await Promise.all([
      computeApi.listStaticIps({ limit: 50, cursor, sort_by: 'created_at', sort_dir: 'desc' }),
      computeApi.listAccounts({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listInstances({ limit: 100 }).catch(() => ({ items: [] })),
    ])
    staticIps.value = ipRes.items
    pagination.value = ipRes.pagination
    currentCursor.value = cursor
    accounts.value = accRes.items
    instances.value = instRes.items

    if (!allocForm.account_id && accRes.items.length > 0) {
      allocForm.account_id = accRes.items[0]!.id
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

async function handleAllocate() {
  if (isReadonly.value || !allocForm.account_id || !allocForm.name.trim()) return
  allocBusy.value = true
  localError.value = null
  try {
    const reqName = allocForm.name.trim()
    const allocRes = await computeApi.allocateStaticIp({
      account_id: allocForm.account_id,
      region: allocForm.region,
      name: reqName,
      attach_instance_id: allocForm.attach_instance_id || null,
    })
    allocOpen.value = false
    allocForm.name = ''
    allocForm.attach_instance_id = ''
    notice.value = `已提交静态 IPv4「${reqName}」申请任务（Job: ${allocRes.job_id || allocRes.status_url}）。`
    await loadAll(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    allocBusy.value = false
  }
}

function openTargetModal(ip: ApiSchemas['StaticIpItem'], mode: 'attach' | 'migrate') {
  targetStaticIp.value = ip
  targetModalMode.value = mode
  const candidates = instances.value.filter(
    (i) => i.region === ip.region && i.id !== ip.attached_instance_id,
  )
  targetInstanceId.value = candidates[0]?.id || ''
  targetModalOpen.value = true
}

async function handleTargetSubmit() {
  if (!targetStaticIp.value || !targetInstanceId.value || isReadonly.value) return
  targetBusy.value = true
  localError.value = null
  try {
    if (targetModalMode.value === 'attach') {
      const res = await computeApi.attachStaticIp(targetStaticIp.value.id, targetInstanceId.value)
      notice.value = `已提交静态 IP 绑定任务（Job: ${res.job_id || 'accepted'}）。`
    } else {
      const res = await computeApi.migrateStaticIp(targetStaticIp.value.id, targetInstanceId.value)
      notice.value = `已提交同区域静态 IP 迁移任务（Job: ${res.job_id || 'accepted'}）。若迁移失败将保留原绑定状态供恢复。`
    }
    targetModalOpen.value = false
    await loadAll(currentCursor.value, true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    targetBusy.value = false
  }
}

function promptDetach(ip: ApiSchemas['StaticIpItem']) {
  dangerAction.value = 'detach'
  dangerTarget.value = ip
  dangerOpen.value = true
}

function promptRelease(ip: ApiSchemas['StaticIpItem']) {
  dangerAction.value = 'release'
  dangerTarget.value = ip
  dangerOpen.value = true
}

async function handleDangerConfirm() {
  if (!dangerTarget.value || isReadonly.value) return
  const ip = dangerTarget.value
  dangerBusy.value = true
  localError.value = null
  try {
    if (dangerAction.value === 'detach') {
      const res = await computeApi.detachStaticIp(ip.id)
      dangerOpen.value = false
      notice.value = `已提交解绑静态 IP「${ip.ip_address}」（Job: ${res.job_id || 'accepted'}）。解绑后将进入闲置计费状态，如不再使用请及时释放。`
    } else {
      const token = await acquireComputeConfirmationToken({
        action: 'static_ip.release',
        actionLabel: `永久释放静态 IPv4「${ip.ip_address}」`,
        resources: [
          {
            resource_type: 'instance',
            resource_id: ip.id,
            generation: 1,
          },
        ],
        params: { action: 'static_ip.release', target: ip.id, params: { force_detach: false } },
      })
      if (!token) {
        dangerBusy.value = false
        return
      }
      const res = await computeApi.releaseStaticIp(ip.id, token)
      dangerOpen.value = false
      notice.value = `已提交释放静态 IP「${ip.ip_address}」任务（Job: ${res.job_id || 'accepted'}）。`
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
  <div class="cp-page cp-compute-page" data-testid="static-ips-view">
    <PageHeader
      title="静态 IPv4 管理"
      :count="pagination.total_count ?? staticIps.length"
      subtitle="申请、绑定、解绑、同区域授权实例间迁移及释放静态 IPv4 地址；未绑定静态 IP 将产生云端闲置费用。"
      show-bell-link
    >
      <template #actions>
        <button
          type="button"
          class="cp-btn cp-btn-icon"
          :disabled="refreshing"
          aria-label="刷新静态 IP"
          @click="loadAll(currentCursor, true)"
        >
          <CpIcon name="refresh" :size="18" />
        </button>

        <DisabledActionHint
          id="static-ip-alloc-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-primary cp-btn-hero"
              :disabled="disabled"
              :aria-describedby="describedBy"
              data-testid="allocate-static-ip-btn"
              @click="allocOpen = true"
            >
              <CpIcon name="plus" :size="18" />
              <span>申请静态 IPv4</span>
            </button>
          </template>
        </DisabledActionHint>
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" :allow-retry="Boolean(localError?.retryable)" @retry="loadAll(currentCursor, true)" @dismiss="localError = null" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="static-ips-notice">
      {{ notice }}
    </div>

    <div
      v-if="idleIps.length > 0"
      class="cp-notice-box cp-notice-warning"
      role="note"
      data-testid="idle-static-ip-banner"
    >
      <strong>闲置静态 IP 费用提醒：</strong> 当前有 <strong>{{ idleIps.length }}</strong> 个静态 IPv4 未绑定到运行中实例，AWS Lightsail 对未绑定的静态 IP 按小时收取闲置费用，建议绑定或释放。
    </div>

    <div v-if="loading" class="cp-table-card" style="padding: 20px;" role="status" aria-label="正在加载静态 IP">
      <div class="cp-form-stack">
        <div v-for="n in 4" :key="n" class="cp-skeleton-row" />
      </div>
    </div>

    <EmptyState
      v-else-if="staticIps.length === 0"
      icon="globe"
      title="暂无静态 IPv4 记录"
      description="绑定静态 IPv4 后，实例重启不会变更公网 IP（注意：绑定静态 IP 后不支持动态换 IP）。"
      data-testid="static-ips-empty"
    >
      <template #actions>
        <button v-if="canWrite" type="button" class="cp-btn cp-btn-primary" @click="allocOpen = true">
          ＋ 申请静态 IPv4
        </button>
      </template>
    </EmptyState>

    <template v-else>
      <section class="cp-table-card" aria-label="静态 IPv4 列表">
        <div class="cp-table-wrap">
          <table class="cp-table" data-testid="static-ips-table">
            <thead>
              <tr>
                <th>名称 / IPv4 地址</th>
                <th>区域</th>
                <th>绑定实例与闲置状态</th>
                <th>创建时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="ip in staticIps" :key="ip.id" :data-testid="`static-ip-row-${ip.id}`">
                <td>
                  <strong>{{ ip.name }}</strong>
                  <div class="cp-row-actions cp-num" style="margin-top: 2px;">
                    <code>{{ ip.ip_address }}</code>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-ghost"
                      aria-label="复制静态 IP"
                      @click="copyToClipboard(ip.ip_address, '静态 IP')"
                    >
                      <CpIcon name="copy" :size="14" />
                    </button>
                  </div>
                </td>
                <td>
                  <div>{{ getInstanceRegionLabel(ip.region) }}</div>
                  <div class="cp-field-help cp-mono">{{ ip.region }}</div>
                </td>
                <td>
                  <div class="cp-chip-list">
                    <span :class="ip.is_attached ? 'cp-badge cp-badge-success' : 'cp-badge cp-badge-warning'">
                      {{ ip.is_attached ? '已绑定' : '未绑定（闲置计费）' }}
                    </span>
                    <span v-if="ip.idle_cost_warning" class="cp-badge cp-badge-danger">
                      闲置费用警告
                    </span>
                  </div>
                  <div class="cp-field-help" style="margin-top: 4px;">
                    <RouterLink v-if="ip.attached_instance_id" :to="`/instances/${ip.attached_instance_id}`">
                      {{ instanceLabel(ip.attached_instance_id) }}
                    </RouterLink>
                    <span v-else>{{ instanceLabel(ip.attached_instance_id) }}</span>
                  </div>
                </td>
                <td class="cp-num">{{ formatUtcDateTime(ip.created_at) }}</td>
                <td>
                  <div class="cp-row-actions">
                    <button
                      v-if="!ip.is_attached"
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-primary"
                      :disabled="isReadonly"
                      :data-testid="`attach-ip-${ip.id}`"
                      @click="openTargetModal(ip, 'attach')"
                    >
                      绑定实例
                    </button>
                    <button
                      v-if="ip.is_attached"
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :disabled="isReadonly"
                      :data-testid="`migrate-ip-${ip.id}`"
                      @click="openTargetModal(ip, 'migrate')"
                    >
                      同区迁移
                    </button>
                    <button
                      v-if="ip.is_attached"
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-warning"
                      :disabled="isReadonly"
                      :data-testid="`detach-ip-${ip.id}`"
                      @click="promptDetach(ip)"
                    >
                      解绑
                    </button>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-danger"
                      :disabled="isReadonly || ip.is_attached"
                      :title="ip.is_attached ? '请先解绑后再释放静态 IP' : undefined"
                      :data-testid="`release-ip-${ip.id}`"
                      @click="promptRelease(ip)"
                    >
                      永久释放
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards" style="padding: 12px;">
          <article v-for="ip in staticIps" :key="ip.id" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ ip.name }} (<code class="cp-num">{{ ip.ip_address }}</code>)</strong>
              <span :class="ip.is_attached ? 'cp-badge cp-badge-success' : 'cp-badge cp-badge-warning'">
                {{ ip.is_attached ? '已绑定' : '闲置计费' }}
              </span>
            </div>
            <div class="cp-field-help">{{ getInstanceRegionLabel(ip.region) }} · {{ instanceLabel(ip.attached_instance_id) }}</div>
            <div class="cp-row-actions">
              <button v-if="!ip.is_attached" type="button" class="cp-btn cp-btn-sm cp-btn-primary" :disabled="isReadonly" @click="openTargetModal(ip, 'attach')">绑定</button>
              <button v-if="ip.is_attached" type="button" class="cp-btn cp-btn-sm" :disabled="isReadonly" @click="openTargetModal(ip, 'migrate')">迁移</button>
              <button v-if="ip.is_attached" type="button" class="cp-btn cp-btn-sm cp-btn-warning" :disabled="isReadonly" @click="promptDetach(ip)">解绑</button>
              <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="isReadonly || ip.is_attached" @click="promptRelease(ip)">释放</button>
            </div>
          </article>
        </div>
      </section>

      <footer class="cp-pagination">
        <span class="cp-field-help cp-num">当前 {{ staticIps.length }} 个静态 IP</span>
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

    <!-- Allocate Modal -->
    <ComputeModal :open="allocOpen" title="申请静态 IPv4" @close="allocOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleAllocate">
        <div class="cp-field-group">
          <label for="alloc-account">云账号</label>
          <select id="alloc-account" v-model="allocForm.account_id" class="cp-select" required>
            <option v-for="a in accounts" :key="a.id" :value="a.id">{{ a.alias }}</option>
          </select>
        </div>
        <div class="cp-field-group">
          <label for="alloc-region">区域</label>
          <select id="alloc-region" v-model="allocForm.region" class="cp-select" required>
            <option v-for="r in COMMON_LIGHTSAIL_REGIONS" :key="r.id" :value="r.id">{{ r.name }} ({{ r.id }})</option>
          </select>
        </div>
        <div class="cp-field-group">
          <label for="alloc-name">静态 IP 名称</label>
          <input id="alloc-name" v-model="allocForm.name" type="text" class="cp-input" required placeholder="例如 sg-edge-eip" data-testid="alloc-name-input" />
        </div>
        <div class="cp-field-group">
          <label for="alloc-attach-inst">立即绑定到同区域实例（强烈推荐，避免闲置费用）</label>
          <select id="alloc-attach-inst" v-model="allocForm.attach_instance_id" class="cp-select">
            <option value="">暂不绑定（将产生闲置费用）</option>
            <option v-for="i in sameRegionInstancesForAlloc" :key="i.id" :value="i.id">{{ i.alias }} ({{ i.region }})</option>
          </select>
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="allocOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="allocBusy" data-testid="alloc-submit-btn">确认申请</button>
        </div>
      </form>
    </ComputeModal>

    <!-- Attach / Migrate Modal -->
    <ComputeModal
      :open="targetModalOpen"
      :title="targetModalMode === 'attach' ? '绑定静态 IP 到实例' : '同区域迁移静态 IP'"
      @close="targetModalOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="handleTargetSubmit">
        <div class="cp-notice-box cp-notice-primary">
          静态 IP：<strong class="cp-num">{{ targetStaticIp?.ip_address }}</strong>（区域：{{ targetStaticIp?.region }}）
        </div>
        <div class="cp-field-group">
          <label for="target-inst-select">选择同区域目标实例</label>
          <select id="target-inst-select" v-model="targetInstanceId" class="cp-select" required data-testid="target-instance-select">
            <option v-for="i in sameRegionInstancesForTarget" :key="i.id" :value="i.id">{{ i.alias }} ({{ i.public_ipv4 || '无IPv4' }})</option>
          </select>
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="targetModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="targetBusy" data-testid="target-submit-btn">确认执行</button>
        </div>
      </form>
    </ComputeModal>

    <!-- ConfirmDangerModal for Detach or Release -->
    <ConfirmDangerModal
      v-if="dangerTarget"
      :open="dangerOpen"
      mode="high_risk"
      :title="dangerAction === 'detach' ? '解绑静态 IPv4（将产生闲置费用）' : '永久释放静态 IPv4（不可逆）'"
      :resource-name="`${dangerTarget.name} (${dangerTarget.ip_address})`"
      :requires-reauth="dangerAction === 'release'"
      :require-confirm-text="dangerAction === 'release'"
      :expected-confirm-text="dangerTarget.ip_address"
      :impact-summary="
        dangerAction === 'detach'
          ? '解绑后实例将回退到动态公网 IPv4（地址会变化），且未绑定的静态 IP 将开始产生 AWS 闲置计费。'
          : '释放静态 IPv4 后该公网地址将交还 AWS 地址池，无法保证再次申请到相同地址！'
      "
      :billing-notice="
        dangerAction === 'detach'
          ? '未绑定静态 IP 会按小时计费，请及时绑定其他实例或释放。'
          : '释放后立即停止该静态 IP 闲置计费。'
      "
      :loading="dangerBusy"
      @close="dangerOpen = false"
      @request-reauth="auth.openReauthModal('完成安全重认证以释放静态 IPv4')"
      @confirm="handleDangerConfirm"
    />
  </div>
</template>
