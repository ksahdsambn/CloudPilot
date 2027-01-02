<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import AutomationModal from '../components/AutomationModal.vue'
import AutomationSubnav from '../components/AutomationSubnav.vue'
import { automationApi } from '../api'
import '../automation.css'
import {
  checkInstanceIpRotationPreflight,
  COMMON_TIMEZONES,
  IP_ROTATION_MODE_LABELS,
  isValidIanaTimezone,
  validateFiveFieldCron,
} from '../helpers'

const auth = useAuthStore()

const loading = ref(true)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const policies = ref<ApiSchemas['IpRotationPolicy'][]>([])
const instances = ref<ApiSchemas['InstanceSummary'][]>([])
const searchText = ref('')

const isReadonly = computed(() => auth.isReadonly.value)
const isAdmin = computed(() => auth.isSuperAdmin.value)
const canWrite = computed(() => !isReadonly.value && Boolean(auth.state.user))

const formOpen = ref(false)
const formBusy = ref(false)
const formError = ref('')
const editingPolicy = ref<ApiSchemas['IpRotationPolicy'] | null>(null)

const form = reactive({
  name: '',
  instance_ids: [] as string[],
  custom_instance_ids: '',
  interval_mode: 'every_n_hours' as ApiSchemas['IpRotationPolicy']['interval_mode'],
  every_n_hours: 12,
  cron_expr: '0 */6 * * *',
  timezone: 'Asia/Shanghai',
  maintenance_window: '02:00-04:00',
  sequential_batch: true,
  cooldown_seconds: 600,
  daily_limit: 5,
  enabled: true,
})

const deleteModalOpen = ref(false)
const deleteBusy = ref(false)
const deletingPolicy = ref<ApiSchemas['IpRotationPolicy'] | null>(null)

const instanceById = computed(() => {
  const map = new Map<string, ApiSchemas['InstanceSummary']>()
  for (const inst of instances.value) {
    map.set(inst.id, inst)
  }
  return map
})

const preflightList = computed(() =>
  instances.value.map((inst) => ({
    instance: inst,
    preflight: checkInstanceIpRotationPreflight(inst),
  })),
)

const filteredPolicies = computed(() => {
  const q = searchText.value.trim().toLowerCase()
  return policies.value.filter((p) => {
    if (!q) return true
    const hay = `${p.name} ${p.id} ${p.instance_ids.join(' ')}`.toLowerCase()
    return hay.includes(q)
  })
})

const resolvedInstanceIds = computed(() => {
  const set = new Set<string>(form.instance_ids)
  for (const part of form.custom_instance_ids.split(',')) {
    const t = part.trim()
    if (t) set.add(t)
  }
  return Array.from(set)
})

const selectedPreflightWarnings = computed(() => {
  const warnings: { id: string; alias: string; reasons: string[] }[] = []
  for (const id of resolvedInstanceIds.value) {
    const inst = instanceById.value.get(id)
    if (!inst) continue
    const res = checkInstanceIpRotationPreflight(inst)
    if (!res.eligible) {
      warnings.push({ id, alias: inst.alias, reasons: res.reasons })
    }
  }
  return warnings
})

const cronValidation = computed(() => {
  if (form.interval_mode !== 'cron') return { valid: true }
  return validateFiveFieldCron(form.cron_expr)
})

const timezoneValid = computed(() => isValidIanaTimezone(form.timezone))

async function loadData() {
  loading.value = true
  localError.value = null
  try {
    const [polRes, instRes] = await Promise.all([
      automationApi.listIpRotationPolicies({ limit: 100 }),
      automationApi.listInstances({ limit: 100 }).catch(() => ({
        items: [] as ApiSchemas['InstanceSummary'][],
      })),
    ])
    policies.value = polRes.items
    instances.value = instRes.items
    updatedAt.value = new Date().toISOString()
    auth.markDataFresh(updatedAt.value)
  } catch (err) {
    localError.value =
      err instanceof ApiError
        ? err
        : new ApiError({
            status: 500,
            code: 'LOAD_IP_ROTATION_FAILED',
            message: '加载自动换 IP 策略失败',
            requestId: '',
            retryable: true,
          })
  } finally {
    loading.value = false
  }
}

function openCreateModal() {
  editingPolicy.value = null
  formError.value = ''
  form.name = ''
  const firstEligible = preflightList.value.find((x) => x.preflight.eligible)?.instance.id
  form.instance_ids = firstEligible ? [firstEligible] : []
  form.custom_instance_ids = ''
  form.interval_mode = 'every_n_hours'
  form.every_n_hours = 12
  form.cron_expr = '0 */6 * * *'
  form.timezone = auth.state.user?.timezone || 'Asia/Shanghai'
  form.maintenance_window = '02:00-04:00'
  form.sequential_batch = true
  form.cooldown_seconds = 600
  form.daily_limit = 5
  form.enabled = true
  formOpen.value = true
}

function openEditModal(item: ApiSchemas['IpRotationPolicy']) {
  editingPolicy.value = item
  formError.value = ''
  form.name = item.name
  const knownIds = new Set(instances.value.map((i) => i.id))
  form.instance_ids = item.instance_ids.filter((id) => knownIds.has(id))
  form.custom_instance_ids = item.instance_ids.filter((id) => !knownIds.has(id)).join(', ')
  form.interval_mode = item.interval_mode
  form.every_n_hours = item.every_n_hours ?? 12
  form.cron_expr = item.cron_expr ?? '0 */6 * * *'
  form.timezone = item.timezone || 'UTC'
  form.maintenance_window = item.maintenance_window || ''
  form.sequential_batch = item.sequential_batch
  form.cooldown_seconds = item.cooldown_seconds
  form.daily_limit = item.daily_limit
  form.enabled = item.enabled
  formOpen.value = true
}

async function submitPolicy() {
  formError.value = ''
  if (!form.name.trim()) {
    formError.value = '请填写换 IP 策略名称'
    return
  }
  if (resolvedInstanceIds.value.length === 0) {
    formError.value = '请至少选择一个目标实例'
    return
  }
  if (!timezoneValid.value) {
    formError.value = `无效的 IANA 时区：${form.timezone}`
    return
  }
  if (form.interval_mode === 'cron' && !cronValidation.value.valid) {
    formError.value = cronValidation.value.error || 'Cron 表达式无效'
    return
  }
  if (form.interval_mode === 'every_n_hours' && form.every_n_hours < 1) {
    formError.value = '间隔小时数必须至少为 1'
    return
  }

  const payload: ApiSchemas['IpRotationPolicy'] = {
    id: editingPolicy.value?.id || 'pending',
    name: form.name.trim(),
    instance_ids: resolvedInstanceIds.value,
    interval_mode: form.interval_mode,
    every_n_hours: form.interval_mode === 'every_n_hours' ? Math.trunc(form.every_n_hours) : null,
    cron_expr: form.interval_mode === 'cron' ? form.cron_expr.trim() : null,
    timezone: form.timezone.trim(),
    maintenance_window: form.maintenance_window.trim() || null,
    sequential_batch: form.sequential_batch,
    cooldown_seconds: Math.max(0, Math.trunc(form.cooldown_seconds)),
    daily_limit: Math.max(1, Math.trunc(form.daily_limit)),
    enabled: form.enabled,
  }

  formBusy.value = true
  localError.value = null
  try {
    if (editingPolicy.value) {
      await automationApi.updateIpRotationPolicy(editingPolicy.value.id, payload)
      notice.value = `已更新自动换 IP 策略「${payload.name}」`
    } else {
      await automationApi.createIpRotationPolicy(payload)
      notice.value = `已创建自动换 IP 策略「${payload.name}」`
    }
    formOpen.value = false
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  } finally {
    formBusy.value = false
  }
}

async function toggleEnabled(item: ApiSchemas['IpRotationPolicy']) {
  if (!canWrite.value) return
  localError.value = null
  try {
    await automationApi.updateIpRotationPolicy(item.id, {
      ...item,
      enabled: !item.enabled,
    })
    notice.value = !item.enabled ? `已启用换 IP 策略「${item.name}」` : `已暂停换 IP 策略「${item.name}」`
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

async function rotateNow(inst: ApiSchemas['InstanceSummary']) {
  if (!canWrite.value) return
  const check = checkInstanceIpRotationPreflight(inst)
  if (!check.eligible) return
  localError.value = null
  try {
    const accepted = await automationApi.rotateInstanceIpNow(inst.id, inst.generation)
    notice.value = `已提交实例「${inst.alias}」换 IP 任务（${accepted.job_id || accepted.status_url}），执行期间将有短暂断连`
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  }
}

function openDeleteModal(item: ApiSchemas['IpRotationPolicy']) {
  deletingPolicy.value = item
  deleteModalOpen.value = true
}

async function confirmDeletePolicy() {
  if (!deletingPolicy.value) return
  deleteBusy.value = true
  localError.value = null
  try {
    await automationApi.deleteIpRotationPolicy(deletingPolicy.value.id)
    notice.value = `已删除换 IP 策略「${deletingPolicy.value.name}」`
    deleteModalOpen.value = false
    deletingPolicy.value = null
    await loadData()
  } catch (err) {
    localError.value = err instanceof ApiError ? err : null
  } finally {
    deleteBusy.value = false
  }
}

function formatTargets(ids: string[]): string {
  return ids.map((id) => instanceById.value.get(id)?.alias || id).join(', ')
}

function ipModeDescription(inst: ApiSchemas['InstanceSummary']): string {
  if (inst.is_static_ip) return '静态 IPv4（已绑定固定地址，禁止动态换 IP）'
  if (inst.ip_address_type === 'ipv6') return '仅 IPv6（ipv6-only，无动态公网 IPv4）'
  if (inst.ip_address_type === 'dualstack') return '双栈动态 IPv4 + IPv6'
  return '动态公网 IPv4'
}

onMounted(() => {
  void loadData()
})
</script>

<template>
  <section class="cp-page cp-auto-page" data-testid="ip-rotation-view">
    <PageHeader
      title="自动换 IP 策略"
      :count="policies.length"
      count-label="换 IP 策略总数"
      :subtitle="`配置周期、维护窗口、冷却期（默认 600s）与日上限；自动拦截静态 IP、IPv6-only 与活跃锁实例。${isAdmin ? '（管理员可见全量策略）' : '（仅管理本人名下实例）'}`"
    >
      <template #actions>
        <button
          type="button"
          class="cp-btn"
          data-testid="refresh-ip-rotation-btn"
          :disabled="loading"
          :aria-busy="loading"
          @click="loadData"
        >
          <CpIcon name="refresh" :size="16" />
          <span>刷新</span>
        </button>
        <DisabledActionHint
          id="create-ip-rotation-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, title, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-primary"
              data-testid="open-create-ip-rotation-btn"
              :disabled="disabled"
              :aria-describedby="describedBy"
              :title="title"
              @click="openCreateModal"
            >
              <CpIcon name="plus" :size="16" />
              <span>新建换 IP 策略</span>
            </button>
          </template>
        </DisabledActionHint>
      </template>
    </PageHeader>

    <AutomationSubnav />

    <ErrorBanner :error="localError" allow-retry :retrying="loading" @dismiss="localError = null" @retry="loadData" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="ip-rotation-notice">
      {{ notice }}
    </div>

    <div class="cp-notice-box cp-notice-warning">
      <strong>轮换中断提示（JOB-03）：</strong>
      动态换 IP 将依次执行 <code class="cp-mono">StopInstance</code> → 等待 <code class="cp-mono">stopped</code> → 二次核验全部锁与授权 → <code class="cp-mono">StartInstance</code> → 校验新公网 IPv4 并同步 DNS。
      单次任务至多执行一轮停启；若中途触发熔断或人工锁，将暂停开机并保留实际状态告警。
    </div>

    <div class="cp-card">
      <div class="cp-filter-bar">
        <div class="cp-filter-item">
          <label for="ipr-search">搜索策略名称或实例 ID</label>
          <input
            id="ipr-search"
            v-model="searchText"
            type="search"
            class="cp-input"
            placeholder="搜索换 IP 策略…"
            data-testid="ip-rotation-search"
          />
        </div>
        <div v-if="searchText.trim() !== ''" style="display: flex; align-items: flex-end">
          <button type="button" class="cp-btn cp-btn-ghost" @click="searchText = ''">清除筛选</button>
        </div>
      </div>
    </div>

    <div v-if="loading" class="cp-skeleton-card" aria-busy="true" aria-label="正在加载自动换 IP 策略">
      <div class="cp-skeleton-line" style="width: 48%" />
      <div class="cp-skeleton-row" />
      <div class="cp-skeleton-row" />
    </div>

    <EmptyState
      v-else-if="filteredPolicies.length === 0"
      icon="refresh"
      :title="policies.length === 0 ? '暂无自动换 IP 策略' : '暂无匹配的换 IP 策略'"
      :description="
        policies.length === 0
          ? '创建自动换 IP 策略后，将按冷却期、日上限与维护窗口依次轮换符合条件的动态公网 IPv4。'
          : '请调整搜索关键词后再试。'
      "
      data-testid="ip-rotation-empty"
    >
      <template #actions>
        <button v-if="searchText.trim() !== ''" type="button" class="cp-btn" @click="searchText = ''">清除筛选</button>
        <button
          v-else-if="canWrite"
          type="button"
          class="cp-btn cp-btn-primary"
          @click="openCreateModal"
        >
          <CpIcon name="plus" :size="16" />
          <span>新建换 IP 策略</span>
        </button>
      </template>
    </EmptyState>

    <template v-else>
      <div class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table" data-testid="ip-rotation-table">
            <thead>
              <tr>
                <th>策略名称</th>
                <th>周期与维护窗口</th>
                <th>冷却 / 日上限 / 顺序</th>
                <th>目标实例</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in filteredPolicies" :key="item.id" :data-testid="`ip-rotation-row-${item.id}`">
                <td>
                  <strong>{{ item.name }}</strong>
                  <div class="cp-field-help"><code class="cp-mono">{{ item.id }}</code></div>
                </td>
                <td>
                  <span class="cp-badge">{{ IP_ROTATION_MODE_LABELS[item.interval_mode] }}</span>
                  <div class="cp-field-help">
                    <span v-if="item.interval_mode === 'every_n_hours'" class="cp-num">每 {{ item.every_n_hours }} 小时</span>
                    <code v-else-if="item.cron_expr" class="cp-mono">{{ item.cron_expr }}</code>
                    <span v-if="item.timezone"> · {{ item.timezone }}</span>
                  </div>
                  <div v-if="item.maintenance_window" class="cp-field-help">维护窗口：{{ item.maintenance_window }}</div>
                </td>
                <td>
                  <div class="cp-num">冷却 {{ item.cooldown_seconds }} 秒 · 日上限 {{ item.daily_limit }} 次</div>
                  <div class="cp-field-help">{{ item.sequential_batch ? '批量依次轮换' : '并行轮换' }}</div>
                </td>
                <td>{{ formatTargets(item.instance_ids) }}</td>
                <td>
                  <span class="cp-badge" :class="item.enabled ? 'cp-badge-success' : 'cp-badge-warning'">
                    <span class="cp-status-dot" :class="item.enabled ? 'cp-status-dot--success' : 'cp-status-dot--warning'" aria-hidden="true" />
                    {{ item.enabled ? '已启用' : '已暂停' }}
                  </span>
                </td>
                <td>
                  <div class="cp-row-actions">
                    <DisabledActionHint
                      :id="`toggle-ipr-${item.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :data-testid="`toggle-ip-rotation-${item.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="toggleEnabled(item)"
                        >
                          {{ item.enabled ? '暂停' : '恢复' }}
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      :id="`edit-ipr-${item.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm"
                          :data-testid="`edit-ip-rotation-${item.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="openEditModal(item)"
                        >
                          编辑
                        </button>
                      </template>
                    </DisabledActionHint>

                    <DisabledActionHint
                      :id="`del-ipr-${item.id}`"
                      :disabled="!canWrite"
                      reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
                    >
                      <template #default="{ describedBy, title, disabled }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-danger"
                          :data-testid="`delete-ip-rotation-${item.id}`"
                          :disabled="disabled"
                          :aria-describedby="describedBy"
                          :title="title"
                          @click="openDeleteModal(item)"
                        >
                          删除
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

      <div class="cp-mobile-cards" data-testid="ip-rotation-mobile-cards">
        <article v-for="item in filteredPolicies" :key="item.id" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong>{{ item.name }}</strong>
            <span class="cp-badge" :class="item.enabled ? 'cp-badge-success' : 'cp-badge-warning'">
              {{ item.enabled ? '已启用' : '已暂停' }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">轮换模式</span>
            <span>{{ IP_ROTATION_MODE_LABELS[item.interval_mode] }}</span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">冷却 / 日上限</span>
            <span class="cp-num">{{ item.cooldown_seconds }}s / {{ item.daily_limit }} 次</span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">目标实例</span>
            <span>{{ formatTargets(item.instance_ids) }}</span>
          </div>
          <div class="cp-row-actions">
            <button type="button" class="cp-btn cp-btn-sm" :disabled="!canWrite" @click="toggleEnabled(item)">
              {{ item.enabled ? '暂停' : '恢复' }}
            </button>
            <button type="button" class="cp-btn cp-btn-sm" :disabled="!canWrite" @click="openEditModal(item)">
              编辑
            </button>
            <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" :disabled="!canWrite" @click="openDeleteModal(item)">
              删除
            </button>
          </div>
        </article>
      </div>
    </template>

    <!-- Instance Dynamic IPv4 Preflight Matrix -->
    <div class="cp-card" data-testid="ip-rotation-preflight-card">
      <div class="cp-section-header" style="margin-bottom: 10px">
        <div>
          <h2 style="margin: 0; font-size: 18px; font-weight: 700">实例换 IP 预检与单机手动触发</h2>
          <p class="cp-field-help" style="margin-top: 4px">
            自动识别并明确禁止静态 IPv4（<code class="cp-mono">static_ip</code>）、仅 IPv6（<code class="cp-mono">ipv6</code>-only）、流量熔断锁与人工停机/维护锁实例；禁止场景零停机。
          </p>
        </div>
        <RouterLink to="/static-ips" class="cp-btn cp-btn-sm">
          <span>静态 IPv4 管理</span>
          <CpIcon name="arrow-up-right" :size="14" />
        </RouterLink>
      </div>

      <EmptyState
        v-if="preflightList.length === 0"
        icon="instances"
        title="暂无可预检实例"
        description="当前作用域内尚无纳管的云实例。"
      />

      <template v-else>
        <div class="cp-table-wrap">
          <table class="cp-table" data-testid="ip-rotation-preflight-table">
            <thead>
              <tr>
                <th>实例</th>
                <th>公网地址 / IP 类型</th>
                <th>活跃锁</th>
                <th>预检结论与禁止原因</th>
                <th>单机手动换 IP</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="{ instance, preflight } in preflightList" :key="instance.id" :data-testid="`preflight-row-${instance.id}`">
                <td>
                  <strong>{{ instance.alias }}</strong>
                  <div class="cp-field-help"><code class="cp-mono">{{ instance.id }}</code> · {{ instance.state }}</div>
                </td>
                <td>
                  <div class="cp-num">{{ instance.public_ipv4 || '无公网 IPv4' }}</div>
                  <div class="cp-field-help">
                    <span
                      v-if="instance.is_static_ip"
                      class="cp-badge cp-badge-warning"
                      :data-testid="`ip-type-badge-${instance.id}`"
                    >
                      静态 IPv4
                    </span>
                    <span
                      v-else-if="instance.ip_address_type === 'ipv6'"
                      class="cp-badge cp-badge-warning"
                      :data-testid="`ip-type-badge-${instance.id}`"
                    >
                      仅 IPv6 (ipv6-only)
                    </span>
                    <span v-else class="cp-badge cp-badge-primary" :data-testid="`ip-type-badge-${instance.id}`">
                      {{ instance.ip_address_type }}
                    </span>
                  </div>
                </td>
                <td>
                  <span v-if="instance.active_lock_types.length === 0" class="cp-field-help">无锁定</span>
                  <span v-else class="cp-badge cp-badge-warning">{{ instance.active_lock_types.join(', ') }}</span>
                </td>
                <td>
                  <span v-if="preflight.eligible" class="cp-badge cp-badge-success">✓ 可动态换 IP</span>
                  <div v-else>
                    <span class="cp-badge cp-badge-danger">⊘ 不支持动态换 IP</span>
                    <ul class="cp-runs-list">
                      <li v-for="r in preflight.reasons" :key="r">{{ r }}</li>
                    </ul>
                  </div>
                </td>
                <td>
                  <DisabledActionHint
                    :id="`rotate-now-${instance.id}`"
                    :disabled="!canWrite || !preflight.eligible"
                    :reason-code="
                      !canWrite
                        ? 'READONLY_OR_INSUFFICIENT_SCOPE'
                        : instance.is_static_ip || instance.ip_address_type === 'ipv6'
                          ? 'STATIC_IP_OR_IPV6_ONLY'
                          : instance.active_lock_types.includes('breaker')
                            ? 'TRAFFIC_BREAKER_LOCKED'
                            : undefined
                    "
                    :reason="canWrite && !preflight.eligible ? preflight.reasons.join('；') : undefined"
                  >
                    <template #default="{ describedBy, title, disabled }">
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-warning"
                        :data-testid="`rotate-now-${instance.id}`"
                        :disabled="disabled"
                        :aria-describedby="describedBy"
                        :title="title"
                        @click="rotateNow(instance)"
                      >
                        立即换 IP
                      </button>
                    </template>
                  </DisabledActionHint>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards" data-testid="ip-rotation-preflight-mobile-cards">
          <article v-for="{ instance, preflight } in preflightList" :key="instance.id" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ instance.alias }}</strong>
              <span class="cp-badge" :class="preflight.eligible ? 'cp-badge-success' : 'cp-badge-danger'">
                {{ preflight.eligible ? '可换 IP' : '已拦截' }}
              </span>
            </div>
            <div class="cp-mobile-card-row">
              <span class="cp-text-muted">地址类型</span>
              <span>{{ ipModeDescription(instance) }}</span>
            </div>
            <div v-if="!preflight.eligible" class="cp-field-help" style="color: var(--cp-danger)">
              {{ preflight.reasons.join('；') }}
            </div>
            <div class="cp-row-actions">
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-warning"
                :disabled="!canWrite || !preflight.eligible"
                @click="rotateNow(instance)"
              >
                立即换 IP
              </button>
            </div>
          </article>
        </div>
      </template>
    </div>

    <AutomationModal
      :open="formOpen"
      :title="editingPolicy ? `编辑换 IP 策略：${editingPolicy.name}` : '新建自动换 IP 策略'"
      @close="formOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="submitPolicy">
        <div v-if="formError" class="cp-notice-box cp-notice-danger" role="alert">{{ formError }}</div>

        <div class="cp-field-group">
          <label for="ipr-name">策略名称</label>
          <input id="ipr-name" v-model="form.name" type="text" class="cp-input" required data-testid="ipr-name-input" />
        </div>

        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="ipr-mode">轮换模式</label>
            <select id="ipr-mode" v-model="form.interval_mode" class="cp-select" data-testid="ipr-mode-select">
              <option v-for="(label, m) in IP_ROTATION_MODE_LABELS" :key="m" :value="m">{{ label }}</option>
            </select>
          </div>
          <div v-if="form.interval_mode === 'every_n_hours'" class="cp-field-group">
            <label for="ipr-hours">每隔 N 小时</label>
            <input id="ipr-hours" v-model.number="form.every_n_hours" type="number" min="1" class="cp-input" />
          </div>
          <div v-if="form.interval_mode === 'cron'" class="cp-field-group">
            <label for="ipr-cron">五字段 Cron</label>
            <input id="ipr-cron" v-model="form.cron_expr" type="text" class="cp-input" data-testid="ipr-cron-input" />
            <p v-if="!cronValidation.valid" class="cp-field-error">{{ cronValidation.error }}</p>
          </div>
        </div>

        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="ipr-tz">IANA 时区</label>
            <input id="ipr-tz" v-model="form.timezone" list="cp-ipr-tz-list" class="cp-input" data-testid="ipr-tz-input" />
            <datalist id="cp-ipr-tz-list">
              <option v-for="tz in COMMON_TIMEZONES" :key="tz" :value="tz" />
            </datalist>
            <p v-if="!timezoneValid" class="cp-field-error">无效的 IANA 时区</p>
          </div>
          <div class="cp-field-group">
            <label for="ipr-window">维护窗口（可选，如 02:00-04:00）</label>
            <input id="ipr-window" v-model="form.maintenance_window" type="text" class="cp-input" placeholder="02:00-04:00" />
          </div>
        </div>

        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="ipr-cooldown">冷却时间（秒，默认 600）</label>
            <input id="ipr-cooldown" v-model.number="form.cooldown_seconds" type="number" min="0" class="cp-input" />
          </div>
          <div class="cp-field-group">
            <label for="ipr-daily">每日上限次数</label>
            <input id="ipr-daily" v-model.number="form.daily_limit" type="number" min="1" class="cp-input" />
          </div>
        </div>

        <div class="cp-field-group">
          <label>目标实例</label>
          <div v-if="instances.length > 0" class="cp-chip-list">
            <label v-for="inst in instances" :key="inst.id" class="cp-check-label" style="display: inline-flex; gap: 6px; align-items: center;">
              <input v-model="form.instance_ids" type="checkbox" :value="inst.id" />
              <span>{{ inst.alias }} ({{ inst.is_static_ip ? '静态IP' : inst.ip_address_type }})</span>
            </label>
          </div>
          <input v-model="form.custom_instance_ids" type="text" class="cp-input" placeholder="或输入逗号分隔的实例 ID" />
        </div>

        <div v-if="selectedPreflightWarnings.length > 0" class="cp-notice-box cp-notice-warning" data-testid="ipr-preflight-warning">
          <strong>预检拦截提醒：</strong>以下所选实例当前不符合动态换 IP 条件，执行时将被自动拦截（零停机）：
          <ul class="cp-runs-list">
            <li v-for="w in selectedPreflightWarnings" :key="w.id">{{ w.alias }}：{{ w.reasons.join('；') }}</li>
          </ul>
        </div>

        <div class="cp-row-actions">
          <label class="cp-check-label">
            <input v-model="form.sequential_batch" type="checkbox" />
            <span>批量依次轮换（避免同时中断）</span>
          </label>
          <label class="cp-check-label">
            <input v-model="form.enabled" type="checkbox" />
            <span>立即启用</span>
          </label>
        </div>

        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" @click="formOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" data-testid="ipr-submit-btn" :disabled="formBusy || !timezoneValid || !cronValidation.valid">
            {{ formBusy ? '保存中…' : editingPolicy ? '保存修改' : '确认创建' }}
          </button>
        </div>
      </form>
    </AutomationModal>

    <ConfirmDangerModal
      :open="deleteModalOpen"
      mode="high_risk"
      title="确认删除自动换 IP 策略"
      :resource-name="deletingPolicy?.name || ''"
      :impact-summary="'删除后将停止该策略下的自动公网 IPv4 轮换任务。'"
      :requires-reauth="false"
      :loading="deleteBusy"
      @close="deleteModalOpen = false"
      @confirm="confirmDeletePolicy"
    />
  </section>
</template>
