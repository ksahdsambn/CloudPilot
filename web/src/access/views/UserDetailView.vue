<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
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
const updatedAt = ref<string | null>(null)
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

async function loadAll() {
  if (!isAdmin.value) {
    loading.value = false
    return
  }
  loading.value = true
  localError.value = null
  try {
    const [u, q, accRes, bundleRes, bpRes] = await Promise.all([
      accessApi.getUser(userId.value),
      accessApi.getUserQuotas(userId.value),
      accessApi.listAccounts({ limit: 100 }).catch(() => ({ items: [] as ApiSchemas['CloudAccount'][] })),
      accessApi.listBundles().catch(() => [] as ApiSchemas['BundleCatalogItem'][]),
      accessApi.listBlueprints().catch(() => [] as ApiSchemas['BlueprintCatalogItem'][]),
    ])
    user.value = u
    quota.value = q
    accounts.value = accRes.items
    bundles.value = bundleRes
    blueprints.value = bpRes
    syncFormFromQuota(q)
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function handleSaveQuota() {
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
    updatedAt.value = new Date().toISOString()
    notice.value = `已保存用户「${user.value.username}」的多维资源配额配置。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    saving.value = false
  }
}

onMounted(() => {
  void loadAll()
})
</script>

<template>
  <section class="cp-access-page" aria-label="用户多维配额配置">
    <header class="cp-access-header">
      <div class="cp-access-title-group">
        <span class="cp-badge cp-badge-primary">用户配额管理 · ID-03</span>
        <h1>
          用户多维配额配置
          <span v-if="user" style="font-weight: 500;">· {{ user.display_name || user.username }}</span>
        </h1>
        <p class="cp-access-subtitle">
          配置可用账号、区域、套餐、镜像、实例台数、日创建、月流量、月预算与单价上限、日换 IP、DDNS 及销毁授权。
        </p>
      </div>
      <div class="cp-access-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="配额数据" />
        <router-link to="/users" class="cp-btn cp-btn-sm">返回用户列表</router-link>
      </div>
    </header>

    <div v-if="!isAdmin" class="cp-notice-box cp-notice-danger" role="alert">
      仅超级管理员可修改用户配额（普通用户与只读用户请前往「我的配额与用量」查看）。
    </div>

    <div class="cp-form-stack" v-else>
      <ErrorBanner :error="localError" @dismiss="localError = null" />
      <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" data-testid="user-quota-notice">
        {{ notice }}
      </div>

      <div v-if="loading" class="cp-card cp-form-stack" role="status">
        <div class="cp-skeleton-line" style="width: 60%" />
        <div class="cp-skeleton-line" style="width: 85%" />
      </div>

      <div class="cp-form-stack" v-else-if="user && quota">
        <!-- User summary -->
        <article class="cp-card cp-access-header" style="align-items: center;">
          <div>
            <strong>{{ user.username }}</strong>（{{ user.email }}）
            <span :class="ROLE_META[user.role].badgeClass" style="margin-left: 8px;">
              {{ ROLE_META[user.role].label }}
            </span>
          </div>
          <div class="cp-field-help">
            当前配额有效期截止：{{ quota.valid_until ? formatUtcDateTime(quota.valid_until) : '永久有效' }}
          </div>
        </article>

        <!-- Live used/reserved/remaining metrics + delayed billed vs committed cost -->
        <div class="cp-grid-3" data-testid="live-quota-metrics">
          <QuotaMetricCard title="实例存量台数" :metric="quota.instances" />
          <QuotaMetricCard title="每日创建次数" :metric="quota.daily_creates" reset-hint="每日 UTC 00:00 重置（删机不退还）" />
          <QuotaMetricCard title="月度流量配额" :metric="quota.monthly_traffic_bytes" :is-bytes="true" reset-hint="每月 UTC 1 日 00:00 重置" />
          <QuotaMetricCard title="每日动态换 IP 次数" :metric="quota.daily_ip_rotations" reset-hint="每日 UTC 00:00 重置" />
          <QuotaMetricCard title="DDNS 绑定记录数" :metric="quota.ddns_records" reset-hint="绑定释放后恢复" />
          <article class="cp-card cp-form-stack" data-testid="budget-cost-separation-card">
            <h3 style="margin: 0; font-size: 14px;">预算与费用隔离视图（延迟入账 vs 已承诺预留）</h3>
            <div class="cp-notice-box cp-notice-primary">
              <div>月预算上限：<strong>{{ formatMoney(quota.monthly_budget) }}</strong></div>
              <div>已入账延迟消费 (Delayed Billed)：<strong>{{ formatMoney(quota.monthly_budget_used) }}</strong></div>
              <div>已承诺预留预计费用 (Committed)：<strong>{{ formatMoney(quota.monthly_budget_reserved) }}</strong></div>
              <div>单机最高月单价上限：<strong>{{ formatMoney(quota.max_instance_price) }}</strong></div>
            </div>
            <p class="cp-field-help">AWS 账单属延迟数据，系统将已承诺预留与已入账消费分开核算且禁止重复扣款。</p>
          </article>
        </div>

        <!-- Full-dimension Quota Editor -->
        <form class="cp-card cp-form-stack" @submit.prevent="handleSaveQuota" data-testid="quota-editor-form">
          <h2 style="margin: 0; font-size: 16px;">编辑全维度配额限制</h2>

          <div class="cp-grid-2">
            <!-- Allowed Accounts -->
            <div class="cp-field-group">
              <label>授权云账号范围（allowed_account_ids）</label>
              <div class="cp-chip-list">
                <label v-for="acc in accounts" :key="acc.id" class="cp-check-label" style="font-weight: 400;">
                  <input
                    type="checkbox"
                    :checked="form.allowed_account_ids.includes(acc.id)"
                    @change="toggleArrayItem(form.allowed_account_ids, acc.id)"
                  />
                  <span>{{ acc.alias }} ({{ acc.id }})</span>
                </label>
                <span v-if="accounts.length === 0" class="cp-field-help">暂无已接入云账号</span>
              </div>
            </div>

            <!-- Allowed Regions -->
            <div class="cp-field-group">
              <label>允许区域范围（allowed_regions）</label>
              <div class="cp-chip-list">
                <label v-for="reg in COMMON_LIGHTSAIL_REGIONS" :key="reg.id" class="cp-check-label" style="font-weight: 400;">
                  <input
                    type="checkbox"
                    :checked="form.allowed_regions.includes(reg.id)"
                    @change="toggleArrayItem(form.allowed_regions, reg.id)"
                  />
                  <span>{{ reg.id }}</span>
                </label>
              </div>
            </div>

            <!-- Allowed Bundles -->
            <div class="cp-field-group">
              <label>允许套餐规格（allowed_bundles）</label>
              <div class="cp-chip-list">
                <label v-for="b in bundles" :key="b.bundle_id" class="cp-check-label" style="font-weight: 400;">
                  <input
                    type="checkbox"
                    :checked="form.allowed_bundles.includes(b.bundle_id)"
                    @change="toggleArrayItem(form.allowed_bundles, b.bundle_id)"
                  />
                  <span>{{ b.bundle_id }} ({{ formatMoney(b.price_per_month) }}/月)</span>
                </label>
              </div>
            </div>

            <!-- Allowed Blueprints -->
            <div class="cp-field-group">
              <label>允许系统镜像（allowed_blueprints）</label>
              <div class="cp-chip-list">
                <label v-for="bp in blueprints" :key="bp.blueprint_id" class="cp-check-label" style="font-weight: 400;">
                  <input
                    type="checkbox"
                    :checked="form.allowed_blueprints.includes(bp.blueprint_id)"
                    @change="toggleArrayItem(form.allowed_blueprints, bp.blueprint_id)"
                  />
                  <span>{{ bp.name }}</span>
                </label>
              </div>
            </div>
          </div>

          <div class="cp-grid-3">
            <div class="cp-field-group">
              <label for="q-max-instances">实例存量台数上限（留空无限制）</label>
              <input id="q-max-instances" v-model="form.max_instances_str" type="text" inputmode="numeric" class="cp-input" />
            </div>
            <div class="cp-field-group">
              <label for="q-daily-creates">每日创建上限（UTC 0 点重置）</label>
              <input id="q-daily-creates" v-model="form.daily_create_limit_str" type="text" inputmode="numeric" class="cp-input" />
            </div>
            <div class="cp-field-group">
              <label for="q-traffic-gib">月度流量上限（GiB，UTC 月界重置）</label>
              <input id="q-traffic-gib" v-model="form.monthly_traffic_gib_str" type="text" inputmode="decimal" class="cp-input" />
            </div>
            <div class="cp-field-group">
              <label for="q-currency">预算核算币种（ISO 4217）</label>
              <input id="q-currency" v-model="form.currency" type="text" maxlength="3" class="cp-input" />
            </div>
            <div class="cp-field-group">
              <label for="q-monthly-budget">月费用预算上限</label>
              <input id="q-monthly-budget" v-model="form.monthly_budget_str" type="text" inputmode="decimal" class="cp-input" placeholder="如 50.00" />
            </div>
            <div class="cp-field-group">
              <label for="q-max-price">最高单机月单价上限</label>
              <input id="q-max-price" v-model="form.max_instance_price_str" type="text" inputmode="decimal" class="cp-input" placeholder="如 12.00" />
            </div>
            <div class="cp-field-group">
              <label for="q-ip-rotations">每日换 IP 次数上限（UTC 0 点重置）</label>
              <input id="q-ip-rotations" v-model="form.daily_ip_rotation_limit_str" type="text" inputmode="numeric" class="cp-input" />
            </div>
            <div class="cp-field-group">
              <label for="q-ddns-limit">DDNS 记录数量上限</label>
              <input id="q-ddns-limit" v-model="form.max_ddns_records_str" type="text" inputmode="numeric" class="cp-input" />
            </div>
            <div class="cp-field-group">
              <label for="q-valid-until">使用期限 / 过期时间（UTC，可选）</label>
              <input id="q-valid-until" v-model="form.valid_until_local" type="datetime-local" class="cp-input" />
            </div>
          </div>

          <div class="cp-grid-2">
            <label class="cp-check-label">
              <input v-model="form.allow_destroy" type="checkbox" data-testid="toggle-allow-destroy" />
              <span>允许手动销毁本人实例（<code>allow_destroy</code>）</span>
            </label>
            <label class="cp-check-label">
              <input v-model="form.allow_auto_destroy" type="checkbox" data-testid="toggle-allow-auto-destroy" />
              <span>允许配置自动销毁规则（<code>allow_auto_destroy</code>，仍受紧急通知渠道门禁约束）</span>
            </label>
          </div>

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
