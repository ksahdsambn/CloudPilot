<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import UserAvatar from '@/components/UserAvatar.vue'
import { useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import QuotaMetricCard from '../components/QuotaMetricCard.vue'
import { accessApi, acquireConfirmationToken } from '../api'
import '../access.css'
import {
  bytesToGibInput,
  COMMON_LIGHTSAIL_REGIONS,
  formatMoney,
  formatUtcDateTime,
  fromDatetimeLocalValue,
  gibInputToBytes,
  moneyToDecimalString,
  parseDecimalToMoney,
  ROLE_META,
  toDatetimeLocalValue,
} from '../helpers'

const route = useRoute()
const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)
const userId = computed(() => String(route.params.id || ''))

const loading = ref(true)
const saving = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const user = ref<ApiSchemas['UserProfile'] | null>(null)
const quota = ref<ApiSchemas['UserQuota'] | null>(null)
const accounts = ref<ApiSchemas['CloudAccount'][]>([])
const bundles = ref<ApiSchemas['BundleCatalogItem'][]>([])
const blueprints = ref<ApiSchemas['BlueprintCatalogItem'][]>([])

const form = reactive({
  allowed_account_ids: [] as string[],
  allowed_regions: [] as string[],
  allowed_bundles: [] as string[],
  allowed_blueprints: [] as string[],
  max_instances_str: '',
  daily_create_limit_str: '',
  monthly_traffic_gib_str: '',
  monthly_budget_str: '',
  max_instance_price_str: '',
  currency: 'USD',
  daily_ip_rotation_limit_str: '',
  max_ddns_records_str: '',
  allow_destroy: false,
  allow_auto_destroy: false,
  valid_until_local: '',
})

function parseOptionalInt(val: string): { ok: boolean; value: number | null } {
  const trimmed = val.trim()
  if (!trimmed) return { ok: true, value: null }
  const num = Number(trimmed)
  if (!Number.isInteger(num) || num < 0) return { ok: false, value: null }
  return { ok: true, value: num }
}

const validationErrors = computed(() => {
  const errs: string[] = []
  if (!parseOptionalInt(form.max_instances_str).ok) errs.push('实例台数上限必须为非负整数')
  if (!parseOptionalInt(form.daily_create_limit_str).ok) errs.push('每日创建上限必须为非负整数')
  if (!parseOptionalInt(form.daily_ip_rotation_limit_str).ok) errs.push('每日换 IP 上限必须为非负整数')
  if (!parseOptionalInt(form.max_ddns_records_str).ok) errs.push('DDNS 记录上限必须为非负整数')
  if (form.monthly_traffic_gib_str.trim() && gibInputToBytes(form.monthly_traffic_gib_str) === null) {
    errs.push('月度流量上限（GiB）必须为非负数字')
  }
  const cur = form.currency.trim().toUpperCase()
  if (!/^[A-Z]{3}$/.test(cur)) {
    errs.push('币种必须为 3 位 ISO 代码（如 USD）')
  }
  const budgetMoney = form.monthly_budget_str.trim()
    ? parseDecimalToMoney(form.monthly_budget_str, cur)
    : undefined
  if (form.monthly_budget_str.trim() && !budgetMoney) {
    errs.push('月费用预算必须为非负金额')
  }
  const priceMoney = form.max_instance_price_str.trim()
    ? parseDecimalToMoney(form.max_instance_price_str, cur)
    : undefined
  if (form.max_instance_price_str.trim() && !priceMoney) {
    errs.push('最高单机月单价必须为非负金额')
  }
  if (budgetMoney && priceMoney && priceMoney.amount_minor > budgetMoney.amount_minor) {
    errs.push('最高单机月单价不能超过用户月度总预算')
  }
  return errs
})

function syncFormFromQuota(q: ApiSchemas['UserQuota']) {
  form.allowed_account_ids = [...q.allowed_account_ids]
  form.allowed_regions = [...q.allowed_regions]
  form.allowed_bundles = [...q.allowed_bundles]
  form.allowed_blueprints = [...q.allowed_blueprints]
  form.max_instances_str = q.instances.limit !== null ? String(q.instances.limit) : ''
  form.daily_create_limit_str = q.daily_creates.limit !== null ? String(q.daily_creates.limit) : ''
  form.monthly_traffic_gib_str = bytesToGibInput(q.monthly_traffic_bytes.limit)
  form.currency = q.monthly_budget?.currency || q.max_instance_price?.currency || 'USD'
  form.monthly_budget_str = moneyToDecimalString(q.monthly_budget)
  form.max_instance_price_str = moneyToDecimalString(q.max_instance_price)
  form.daily_ip_rotation_limit_str =
    q.daily_ip_rotations.limit !== null ? String(q.daily_ip_rotations.limit) : ''
  form.max_ddns_records_str = q.ddns_records.limit !== null ? String(q.ddns_records.limit) : ''
  form.allow_destroy = q.allow_destroy
  form.allow_auto_destroy = q.allow_auto_destroy
  form.valid_until_local = toDatetimeLocalValue(q.valid_until)
}

function toggleArrayItem(list: string[], value: string) {
  const idx = list.indexOf(value)
  if (idx >= 0) list.splice(idx, 1)
  else list.push(value)
}

let loadSeq = 0

async function loadAll() {
  if (!isAdmin.value) {
    loading.value = false
    return
  }
  const seq = ++loadSeq
  const currentId = userId.value
  loading.value = true
  localError.value = null
  try {
    const [u, q, accRes, bundleRes, bpRes] = await Promise.all([
      accessApi.getUser(currentId),
      accessApi.getUserQuotas(currentId),
      accessApi.listAccounts({ limit: 100 }).catch(() => ({ items: [] as ApiSchemas['CloudAccount'][] })),
      accessApi.listBundles().catch(() => [] as ApiSchemas['BundleCatalogItem'][]),
      accessApi.listBlueprints().catch(() => [] as ApiSchemas['BlueprintCatalogItem'][]),
    ])
    if (seq !== loadSeq) return
    user.value = u
    quota.value = q
    accounts.value = accRes.items
    bundles.value = bundleRes
    blueprints.value = bpRes
    syncFormFromQuota(q)
    auth.markDataFresh()
  } catch (err) {
    if (seq !== loadSeq) return
    if (err instanceof ApiError) localError.value = err
  } finally {
    if (seq === loadSeq) {
      loading.value = false
    }
  }
}

async function handleSaveQuota() {
  notice.value = ''
  if (validationErrors.value.length > 0 || !user.value) return
  saving.value = true
  localError.value = null
  try {
    const cur = form.currency.trim().toUpperCase()
    const payload: ApiSchemas['UpdateUserQuotaRequest'] = {
      allowed_account_ids: [...form.allowed_account_ids],
      allowed_regions: [...form.allowed_regions],
      allowed_bundles: [...form.allowed_bundles],
      allowed_blueprints: [...form.allowed_blueprints],
      max_instances: parseOptionalInt(form.max_instances_str).value,
      daily_create_limit: parseOptionalInt(form.daily_create_limit_str).value,
      monthly_traffic_bytes_limit: form.monthly_traffic_gib_str.trim()
        ? gibInputToBytes(form.monthly_traffic_gib_str)
        : null,
      monthly_budget: parseDecimalToMoney(form.monthly_budget_str, cur),
      max_instance_price: parseDecimalToMoney(form.max_instance_price_str, cur),
      daily_ip_rotation_limit: parseOptionalInt(form.daily_ip_rotation_limit_str).value,
      max_ddns_records: parseOptionalInt(form.max_ddns_records_str).value,
      allow_destroy: form.allow_destroy,
      allow_auto_destroy: form.allow_auto_destroy,
      valid_until: fromDatetimeLocalValue(form.valid_until_local),
    }
    const token = await acquireConfirmationToken({
      action: 'update_user_quotas',
      actionLabel: `更新用户「${user.value.username}」多维资源配额`,
      resources: [{ resource_type: 'user', resource_id: user.value.id, generation: 1 }],
      params: payload,
    })
    if (!token) return
    const updated = await accessApi.updateUserQuotas(user.value.id, payload, token)
    quota.value = updated
    syncFormFromQuota(updated)
    auth.markDataFresh()
    notice.value = `已保存用户「${user.value.username}」的多维资源配额配置。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    saving.value = false
  }
}

watch(userId, (newId, oldId) => {
  if (!newId || newId === oldId) return
  user.value = null
  quota.value = null
  localError.value = null
  notice.value = ''
  void loadAll()
})

onMounted(() => {
  void loadAll()
})
</script>

<template>
  <section class="cp-page" aria-label="用户多维配额配置">
    <PageHeader
      :title="user ? `配额配置 · ${user.display_name || user.username}` : '用户多维配额配置'"
      back-to="/users"
      back-label="用户管理"
      breadcrumb="用户配额配置"
      subtitle="配置可用账号、区域、套餐、镜像、实例台数、日创建、月流量、预算与单价上限及销毁授权。"
      :show-search-link="true"
      :show-bell-link="true"
    />

    <div v-if="!isAdmin" class="cp-notice-box cp-notice-danger" role="alert">
      仅超级管理员可修改用户配额（普通用户与只读用户请前往「我的配额与用量」查看）。
    </div>

    <div v-else class="cp-form-stack">
      <ErrorBanner :error="localError" @dismiss="localError = null" />
      <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" data-testid="user-quota-notice">
        {{ notice }}
      </div>

      <div v-if="loading" class="cp-form-stack" role="status" aria-label="正在加载用户配额">
        <div class="cp-skeleton-grid">
          <div v-for="i in 3" :key="i" class="cp-skeleton-card">
            <div class="cp-skeleton-line" style="width: 50%" />
            <div class="cp-skeleton-line" style="width: 85%" />
          </div>
        </div>
      </div>

      <div v-else-if="user && quota" class="cp-form-stack">
        <!-- User Summary -->
        <article class="cp-card cp-user-summary-card">
          <div class="cp-user-summary-left">
            <UserAvatar :name="user.display_name || user.username" :size="48" />
            <div>
              <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                <strong style="font-size: 18px;">{{ user.display_name || user.username }}</strong>
                <span :class="ROLE_META[user.role].badgeClass">{{ ROLE_META[user.role].label }}</span>
              </div>
              <div class="cp-field-help">{{ user.username }} · {{ user.email }}</div>
            </div>
          </div>
          <div class="cp-field-help cp-num">
            配额有效期截止：{{ quota.valid_until ? formatUtcDateTime(quota.valid_until) : '永久有效' }}
          </div>
        </article>

        <!-- Live QuotaMetricCard Cards -->
        <div class="cp-grid-3" data-testid="live-quota-metrics">
          <QuotaMetricCard title="实例存量台数" icon="instances" :metric="quota.instances" />
          <QuotaMetricCard
            title="每日创建次数"
            icon="plus"
            :metric="quota.daily_creates"
            reset-hint="每日 UTC 00:00 重置（删机不退还）"
          />
          <QuotaMetricCard
            title="月度流量配额"
            icon="traffic"
            :metric="quota.monthly_traffic_bytes"
            :is-bytes="true"
            reset-hint="每月 UTC 1 日 00:00 重置"
          />
          <QuotaMetricCard
            title="每日动态换 IP 次数"
            icon="swap"
            :metric="quota.daily_ip_rotations"
            reset-hint="每日 UTC 00:00 重置"
          />
          <QuotaMetricCard
            title="DDNS 绑定记录数"
            icon="dns"
            :metric="quota.ddns_records"
            reset-hint="绑定释放后恢复"
          />
          <article class="cp-card-compact cp-form-stack" data-testid="budget-cost-separation-card">
            <h3 style="margin: 0; font-size: 15px;">预算与费用隔离视图</h3>
            <div class="cp-notice-box cp-notice-primary cp-num">
              <div>月预算上限：<strong>{{ formatMoney(quota.monthly_budget) }}</strong></div>
              <div>已入账延迟消费 (Delayed Billed)：<strong>{{ formatMoney(quota.monthly_budget_used) }}</strong></div>
              <div>已承诺预留预计费用 (Committed)：<strong>{{ formatMoney(quota.monthly_budget_reserved) }}</strong></div>
              <div>单机最高月单价上限：<strong>{{ formatMoney(quota.max_instance_price) }}</strong></div>
            </div>
            <p class="cp-field-help">AWS 账单属延迟数据，系统将已承诺预留与已入账消费分开核算且禁止重复扣款。</p>
          </article>
        </div>

        <!-- Multi-dimensional Authorization & Quota Scope Form -->
        <form class="cp-form-stack" data-testid="quota-editor-form" @submit.prevent="handleSaveQuota">
          <!-- Scope Groups (stacked neatly on mobile by account/region/bundle/blueprint) -->
          <div class="cp-grid-2">
            <article class="cp-card cp-form-stack" data-testid="scope-group-accounts">
              <div class="cp-scope-head">
                <h2 class="cp-scope-title">授权云账号</h2>
                <span class="cp-badge cp-num">已选 {{ form.allowed_account_ids.length }}</span>
              </div>
              <div class="cp-chip-list">
                <label
                  v-for="acc in accounts"
                  :key="acc.id"
                  class="cp-check-label cp-scope-pill"
                >
                  <input
                    type="checkbox"
                    :checked="form.allowed_account_ids.includes(acc.id)"
                    @change="toggleArrayItem(form.allowed_account_ids, acc.id)"
                  />
                  <span>{{ acc.alias }} ({{ acc.id }})</span>
                </label>
                <span v-if="accounts.length === 0" class="cp-field-help">暂无已接入云账号</span>
              </div>
            </article>

            <article class="cp-card cp-form-stack" data-testid="scope-group-regions">
              <div class="cp-scope-head">
                <h2 class="cp-scope-title">允许区域范围</h2>
                <span class="cp-badge cp-num">已选 {{ form.allowed_regions.length }}</span>
              </div>
              <div class="cp-chip-list">
                <label
                  v-for="reg in COMMON_LIGHTSAIL_REGIONS"
                  :key="reg.id"
                  class="cp-check-label cp-scope-pill"
                >
                  <input
                    type="checkbox"
                    :checked="form.allowed_regions.includes(reg.id)"
                    @change="toggleArrayItem(form.allowed_regions, reg.id)"
                  />
                  <span class="cp-mono">{{ reg.id }}</span>
                </label>
              </div>
            </article>

            <article class="cp-card cp-form-stack" data-testid="scope-group-bundles">
              <div class="cp-scope-head">
                <h2 class="cp-scope-title">允许套餐规格</h2>
                <span class="cp-badge cp-num">已选 {{ form.allowed_bundles.length }}</span>
              </div>
              <div class="cp-chip-list">
                <label
                  v-for="b in bundles"
                  :key="b.bundle_id"
                  class="cp-check-label cp-scope-pill"
                >
                  <input
                    type="checkbox"
                    :checked="form.allowed_bundles.includes(b.bundle_id)"
                    @change="toggleArrayItem(form.allowed_bundles, b.bundle_id)"
                  />
                  <span>{{ b.bundle_id }} ({{ formatMoney(b.price_per_month) }}/月)</span>
                </label>
                <span v-if="bundles.length === 0" class="cp-field-help">暂无可用套餐目录</span>
              </div>
            </article>

            <article class="cp-card cp-form-stack" data-testid="scope-group-blueprints">
              <div class="cp-scope-head">
                <h2 class="cp-scope-title">允许系统镜像</h2>
                <span class="cp-badge cp-num">已选 {{ form.allowed_blueprints.length }}</span>
              </div>
              <div class="cp-chip-list">
                <label
                  v-for="bp in blueprints"
                  :key="bp.blueprint_id"
                  class="cp-check-label cp-scope-pill"
                >
                  <input
                    type="checkbox"
                    :checked="form.allowed_blueprints.includes(bp.blueprint_id)"
                    @change="toggleArrayItem(form.allowed_blueprints, bp.blueprint_id)"
                  />
                  <span>{{ bp.name }}</span>
                </label>
                <span v-if="blueprints.length === 0" class="cp-field-help">暂无可用镜像目录</span>
              </div>
            </article>
          </div>

          <!-- Numeric Quota Limits & Permissions -->
          <article class="cp-card cp-form-stack" data-testid="scope-group-limits">
            <h2 class="cp-scope-title">配额数值上限与有效期限</h2>
            <div class="cp-grid-3">
              <div class="cp-field-group">
                <label for="q-max-instances">实例存量台数上限（留空无限制）</label>
                <input id="q-max-instances" v-model="form.max_instances_str" type="text" inputmode="numeric" class="cp-input cp-num" />
              </div>
              <div class="cp-field-group">
                <label for="q-daily-creates">每日创建上限（UTC 0 点重置）</label>
                <input id="q-daily-creates" v-model="form.daily_create_limit_str" type="text" inputmode="numeric" class="cp-input cp-num" />
              </div>
              <div class="cp-field-group">
                <label for="q-traffic-gib">月度流量上限（GiB，UTC 月界重置）</label>
                <input id="q-traffic-gib" v-model="form.monthly_traffic_gib_str" type="text" inputmode="decimal" class="cp-input cp-num" />
              </div>
              <div class="cp-field-group">
                <label for="q-currency">预算核算币种（ISO 4217）</label>
                <input id="q-currency" v-model="form.currency" type="text" maxlength="3" class="cp-input cp-mono" />
              </div>
              <div class="cp-field-group">
                <label for="q-monthly-budget">月费用预算上限</label>
                <input id="q-monthly-budget" v-model="form.monthly_budget_str" type="text" inputmode="decimal" class="cp-input cp-num" placeholder="如 50.00" />
              </div>
              <div class="cp-field-group">
                <label for="q-max-price">最高单机月单价上限</label>
                <input id="q-max-price" v-model="form.max_instance_price_str" type="text" inputmode="decimal" class="cp-input cp-num" placeholder="如 12.00" />
              </div>
              <div class="cp-field-group">
                <label for="q-ip-rotations">每日换 IP 次数上限（UTC 0 点重置）</label>
                <input id="q-ip-rotations" v-model="form.daily_ip_rotation_limit_str" type="text" inputmode="numeric" class="cp-input cp-num" />
              </div>
              <div class="cp-field-group">
                <label for="q-ddns-limit">DDNS 记录数量上限</label>
                <input id="q-ddns-limit" v-model="form.max_ddns_records_str" type="text" inputmode="numeric" class="cp-input cp-num" />
              </div>
              <div class="cp-field-group">
                <label for="q-valid-until">使用期限 / 过期时间（UTC，可选）</label>
                <input id="q-valid-until" v-model="form.valid_until_local" type="datetime-local" class="cp-input" />
              </div>
            </div>
          </article>

          <!-- Destruction Permission Switches -->
          <article class="cp-card cp-form-stack" data-testid="scope-group-permissions">
            <h2 class="cp-scope-title">销毁与危险操作权限开关</h2>
            <div class="cp-grid-2">
              <label class="cp-switch-card" for="q-allow-destroy">
                <div class="cp-switch-text">
                  <strong>允许手动销毁本人实例（<code>allow_destroy</code>）</strong>
                  <span class="cp-field-help">
                    当前状态：{{ form.allow_destroy ? '已开启（允许执行确认销毁）' : '已关闭（禁止手动销毁）' }}
                  </span>
                </div>
                <span class="cp-switch-control">
                  <input
                    id="q-allow-destroy"
                    v-model="form.allow_destroy"
                    type="checkbox"
                    role="switch"
                    :aria-checked="form.allow_destroy"
                    class="cp-switch-input"
                    data-testid="toggle-allow-destroy"
                  />
                  <span class="cp-switch-track" aria-hidden="true" />
                </span>
              </label>

              <label class="cp-switch-card" for="q-allow-auto-destroy">
                <div class="cp-switch-text">
                  <strong>允许配置自动销毁规则（<code>allow_auto_destroy</code>）</strong>
                  <span class="cp-field-help">
                    当前状态：{{ form.allow_auto_destroy ? '已开启（仍受紧急通知渠道门禁约束）' : '已关闭' }}
                  </span>
                </div>
                <span class="cp-switch-control">
                  <input
                    id="q-allow-auto-destroy"
                    v-model="form.allow_auto_destroy"
                    type="checkbox"
                    role="switch"
                    :aria-checked="form.allow_auto_destroy"
                    class="cp-switch-input"
                    data-testid="toggle-allow-auto-destroy"
                  />
                  <span class="cp-switch-track" aria-hidden="true" />
                </span>
              </label>
            </div>
          </article>

          <div v-if="validationErrors.length > 0" class="cp-notice-box cp-notice-danger" role="alert" data-testid="quota-validation-errors">
            <strong>输入校验未通过：</strong>
            <ul style="margin: 4px 0 0; padding-left: 18px;">
              <li v-for="err in validationErrors" :key="err">{{ err }}</li>
            </ul>
          </div>

          <div class="cp-access-actions" style="justify-content: flex-end;">
            <DisabledActionHint
              id="save-quota-hint"
              :disabled="saving || validationErrors.length > 0"
              :reason="validationErrors[0] || '正在保存'"
            >
              <template #default="{ describedBy }">
                <button
                  type="submit"
                  class="cp-btn cp-btn-primary"
                  :disabled="saving || validationErrors.length > 0"
                  :aria-describedby="describedBy"
                  data-testid="save-quota-btn"
                >
                  {{ saving ? '保存中…' : '完成 5 分钟重认证并保存配额' }}
                </button>
              </template>
            </DisabledActionHint>
          </div>
        </form>
      </div>
    </div>
  </section>
</template>

<style scoped>
.cp-user-summary-card {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.cp-user-summary-left {
  display: flex;
  align-items: center;
  gap: 14px;
}

.cp-scope-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.cp-scope-title {
  margin: 0;
  font-size: 16px;
  line-height: 24px;
  font-weight: 700;
  color: var(--cp-text);
}

.cp-scope-pill {
  padding: 6px 10px;
  border: 1px solid var(--cp-border);
  border-radius: 10px;
  background: var(--cp-surface-muted);
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
}

.cp-switch-card {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  padding: 14px 16px;
  border-radius: var(--cp-radius-sm);
  border: 1px solid var(--cp-border);
  background: var(--cp-surface-muted);
  cursor: pointer;
}

.cp-switch-text {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 14px;
}

.cp-switch-control {
  position: relative;
  display: inline-flex;
  align-items: center;
  flex-shrink: 0;
}

.cp-switch-input {
  position: absolute;
  opacity: 0;
  width: 44px;
  height: 26px;
  margin: 0;
  cursor: pointer;
}

.cp-switch-track {
  width: 44px;
  height: 26px;
  border-radius: 999px;
  background: var(--cp-border-strong);
  position: relative;
  pointer-events: none;
  transition: background-color 160ms var(--cp-ease-enter);
}

.cp-switch-track::after {
  content: '';
  position: absolute;
  top: 3px;
  left: 3px;
  width: 20px;
  height: 20px;
  border-radius: 50%;
  background: #ffffff;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.2);
  transition: transform 160ms var(--cp-ease-enter);
}

.cp-switch-input:checked + .cp-switch-track {
  background: var(--cp-primary);
}

.cp-switch-input:checked + .cp-switch-track::after {
  transform: translateX(18px);
}

.cp-switch-input:focus-visible + .cp-switch-track {
  outline: 2px solid var(--cp-focus);
  outline-offset: 2px;
}
</style>
