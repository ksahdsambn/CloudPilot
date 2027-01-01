<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { consoleApi } from '../api'
import '../console.css'
import { formatMoney, moneyToDecimalNumber, moneyToDecimalString, parseDecimalToMoney } from '../helpers'

const auth = useAuthStore()
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const isReadonly = computed(() => auth.isReadonly.value)
const canWriteBudgets = computed(() => !isReadonly.value)

const loading = ref(true)
const saving = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const items = ref<ApiSchemas['CostBudget'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta'] | null>(null)
const cursorStack = ref<string[]>([])
const currentCursor = ref<string | undefined>(undefined)
const sortDir = ref<'asc' | 'desc'>('asc')

// Create / Edit modal state
const formOpen = ref(false)
const editingBudgetId = ref<string | null>(null)
const formName = ref('')
const formScopeType = ref<'global' | 'account' | 'user'>('user')
const formScopeId = ref('')
const formAmount = ref('20.00')
const formCurrency = ref('USD')
const formAlertsText = ref('50, 80, 100')
const formPauseOnExceeded = ref(false)

// Delete confirmation state
const deleteTarget = ref<ApiSchemas['CostBudget'] | null>(null)
const deleting = ref(false)

function utilizationPercent(budget: ApiSchemas['CostBudget']): number | null {
  const limit = moneyToDecimalNumber(budget.limit_amount)
  const actual = moneyToDecimalNumber(budget.actual_spend)
  if (limit === null || limit <= 0 || actual === null) return null
  return Math.round((actual / limit) * 100)
}

function triggeredThresholds(budget: ApiSchemas['CostBudget']): number[] {
  const pct = utilizationPercent(budget)
  if (pct === null) return []
  return budget.alert_percentages.filter((t) => pct >= t)
}

function canEditBudget(budget: ApiSchemas['CostBudget']): boolean {
  if (isReadonly.value) return false
  if (budget.source === 'aws_budgets') return false
  if (isSuperAdmin.value) return true
  return budget.scope_type === 'user'
}

async function loadBudgets(cursor?: string) {
  loading.value = true
  localError.value = null
  try {
    const res = await consoleApi.listBudgets({
      limit: 50,
      cursor,
      sort_by: 'name',
      sort_dir: sortDir.value,
    })
    items.value = res.items
    pagination.value = res.pagination
    currentCursor.value = cursor
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

function openCreateForm() {
  if (!canWriteBudgets.value) return
  editingBudgetId.value = null
  formName.value = ''
  formScopeType.value = isSuperAdmin.value ? 'global' : 'user'
  formScopeId.value = isSuperAdmin.value ? '' : (auth.state.user?.id ?? '')
  formAmount.value = '20.00'
  formCurrency.value = 'USD'
  formAlertsText.value = '50, 80, 100'
  formPauseOnExceeded.value = false
  formOpen.value = true
}

function openEditForm(budget: ApiSchemas['CostBudget']) {
  if (!canEditBudget(budget)) return
  editingBudgetId.value = budget.id
  formName.value = budget.name
  formScopeType.value = isSuperAdmin.value ? budget.scope_type : 'user'
  formScopeId.value = budget.scope_id ?? (isSuperAdmin.value ? '' : (auth.state.user?.id ?? ''))
  formAmount.value = moneyToDecimalString(budget.limit_amount) || '20.00'
  formCurrency.value = budget.limit_amount.currency
  formAlertsText.value = budget.alert_percentages.join(', ')
  formPauseOnExceeded.value = budget.pause_create_on_exceeded
  formOpen.value = true
}

function parseAlertPercentages(raw: string): number[] {
  const nums = raw
    .split(',')
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 200)
  return Array.from(new Set(nums)).sort((a, b) => a - b)
}

async function submitBudgetForm() {
  if (!canWriteBudgets.value) return
  const limitMoney = parseDecimalToMoney(formAmount.value, formCurrency.value)
  if (!limitMoney || !formName.value.trim()) {
    return
  }
  const effectiveScopeType = isSuperAdmin.value ? formScopeType.value : 'user'
  const effectiveScopeId =
    effectiveScopeType === 'global'
      ? null
      : (formScopeId.value.trim() || (!isSuperAdmin.value ? (auth.state.user?.id ?? null) : null))

  const body: ApiSchemas['CreateBudgetRequest'] = {
    name: formName.value.trim(),
    scope_type: effectiveScopeType,
    scope_id: effectiveScopeId,
    limit_amount: limitMoney,
    alert_percentages: parseAlertPercentages(formAlertsText.value),
    pause_create_on_exceeded: formPauseOnExceeded.value,
  }

  saving.value = true
  localError.value = null
  try {
    if (editingBudgetId.value) {
      await consoleApi.updateBudget(editingBudgetId.value, body)
      notice.value = `已更新预算「${body.name}」。`
    } else {
      await consoleApi.createBudget(body)
      notice.value = `已创建预算「${body.name}」。`
    }
    formOpen.value = false
    auth.announceStatus(notice.value, 'polite')
    await loadBudgets(currentCursor.value)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    saving.value = false
  }
}

async function confirmDeleteBudget() {
  if (!deleteTarget.value || !canEditBudget(deleteTarget.value)) return
  deleting.value = true
  localError.value = null
  try {
    await consoleApi.deleteBudget(deleteTarget.value.id)
    notice.value = `已删除预算「${deleteTarget.value.name}」。`
    deleteTarget.value = null
    auth.announceStatus(notice.value, 'polite')
    await loadBudgets(currentCursor.value)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    deleting.value = false
  }
}

function nextPage() {
  if (!pagination.value?.next_cursor) return
  cursorStack.value.push(currentCursor.value ?? '')
  void loadBudgets(pagination.value.next_cursor)
}

function prevPage() {
  if (cursorStack.value.length === 0) return
  const prev = cursorStack.value.pop()
  void loadBudgets(prev || undefined)
}

onMounted(() => {
  void loadBudgets()
})
</script>

<template>
  <section class="cp-console-page" data-testid="cost-budgets-page">
    <header class="cp-console-header">
      <div class="cp-console-title-group">
        <span class="cp-badge cp-badge-primary">
          {{ isSuperAdmin ? '全局/账号/用户预算管理' : isReadonly ? '个人预算只读视图' : '个人预算管理' }}
        </span>
        <h1>AWS Budgets 与面板预算</h1>
        <p class="cp-console-subtitle">
          配置百分比告警阈值与超预算暂停新建实例策略；AWS Budgets 同步项以只读方式展示。
        </p>
      </div>
      <div class="cp-console-actions">
        <button
          v-if="canWriteBudgets"
          type="button"
          class="cp-btn cp-btn-primary"
          data-testid="budget-create-btn"
          @click="openCreateForm"
        >
          {{ isSuperAdmin ? '新建预算' : '新建个人预算' }}
        </button>
        <DisabledActionHint
          v-else
          id="budget-create-disabled"
          :disabled="true"
          reason="当前为只读角色（readonly），无权创建或修改预算策略"
        />
      </div>
    </header>

    <nav class="cp-tabs" aria-label="费用中心导航">
      <router-link class="cp-tab-btn" to="/cost">成本总览</router-link>
      <router-link class="cp-tab-btn" to="/cost/credits">AWS Credits</router-link>
      <router-link class="cp-tab-btn active" to="/cost/budgets">预算与告警</router-link>
    </nav>

    <ErrorBanner
      :error="localError"
      :allow-retry="true"
      @retry="loadBudgets(currentCursor)"
      @dismiss="localError = null"
    />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite">
      {{ notice }}
    </div>

    <div v-if="formOpen && canWriteBudgets" class="cp-card" data-testid="budget-form-card">
      <h2 style="margin: 0 0 10px; font-size: 16px">
        {{ editingBudgetId ? '编辑面板预算' : '创建面板预算' }}
      </h2>
      <form class="cp-form-stack" @submit.prevent="submitBudgetForm">
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="budget-name">预算名称</label>
            <input
              id="budget-name"
              v-model="formName"
              type="text"
              class="cp-input-inline"
              required
              maxlength="128"
              placeholder="例如 月度 Lightsail 告警预算"
              data-testid="budget-name-input"
            />
          </div>

          <div class="cp-field-group">
            <label for="budget-scope-type">作用域</label>
            <select
              id="budget-scope-type"
              v-model="formScopeType"
              class="cp-input-inline"
              :disabled="!isSuperAdmin"
              data-testid="budget-scope-select"
            >
              <option v-if="isSuperAdmin" value="global">全局 (global)</option>
              <option v-if="isSuperAdmin" value="account">云账号 (account)</option>
              <option value="user">个人用户 (user)</option>
            </select>
          </div>

          <div v-if="formScopeType !== 'global'" class="cp-field-group">
            <label for="budget-scope-id">作用域目标 ID</label>
            <input
              id="budget-scope-id"
              v-model="formScopeId"
              type="text"
              class="cp-input-inline"
              :readonly="!isSuperAdmin"
              placeholder="账号 ID 或用户 ID"
              data-testid="budget-scope-id-input"
            />
          </div>

          <div class="cp-field-group">
            <label for="budget-amount">预算上限金额</label>
            <div class="cp-row-actions">
              <input
                id="budget-currency"
                v-model="formCurrency"
                type="text"
                class="cp-input-inline"
                style="width: 80px"
                maxlength="3"
                aria-label="币种"
              />
              <input
                id="budget-amount"
                v-model="formAmount"
                type="number"
                step="0.01"
                min="0.01"
                class="cp-input-inline"
                style="flex: 1"
                required
                data-testid="budget-amount-input"
              />
            </div>
          </div>

          <div class="cp-field-group">
            <label for="budget-alerts">告警百分比阈值（逗号分隔）</label>
            <input
              id="budget-alerts"
              v-model="formAlertsText"
              type="text"
              class="cp-input-inline"
              placeholder="50, 80, 100"
              data-testid="budget-alerts-input"
            />
          </div>
        </div>

        <label style="display: flex; align-items: center; gap: 8px; font-size: 13px">
          <input v-model="formPauseOnExceeded" type="checkbox" data-testid="budget-pause-checkbox" />
          <span>超预算后自动暂停新建服务器实例（`pause_create_on_exceeded`）</span>
        </label>

        <div class="cp-row-actions">
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="saving" data-testid="budget-save-btn">
            {{ saving ? '保存中…' : '保存预算' }}
          </button>
          <button type="button" class="cp-btn" @click="formOpen = false">取消</button>
        </div>
      </form>
    </div>

    <div class="cp-card">
      <div class="cp-console-header" style="margin-bottom: 10px">
        <h2 style="margin: 0; font-size: 16px">预算列表与阈值状态</h2>
        <div class="cp-row-actions">
          <label for="budget-sort-dir" class="sr-only">排序方向</label>
          <select
            id="budget-sort-dir"
            v-model="sortDir"
            class="cp-input-inline"
            @change="loadBudgets()"
          >
            <option value="asc">名称升序</option>
            <option value="desc">名称降序</option>
          </select>
        </div>
      </div>

      <div v-if="loading && items.length === 0" class="cp-empty-state">正在加载预算列表…</div>
      <div v-else-if="items.length === 0" class="cp-empty-state" data-testid="budgets-empty">
        暂无预算策略记录。
      </div>

      <template v-else>
        <div class="cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr>
                <th>预算名称与来源</th>
                <th>作用域</th>
                <th>上限 / 实际 / 承诺估算</th>
                <th>告警阈值与执行策略</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="b in items" :key="b.id" :data-testid="`budget-row-${b.id}`">
                <td>
                  <strong>{{ b.name }}</strong>
                  <div class="cp-row-actions" style="margin-top: 4px">
                    <span class="cp-badge" :class="b.source === 'aws_budgets' ? 'cp-badge-primary' : ''">
                      {{ b.source === 'aws_budgets' ? 'AWS Budgets（只读同步）' : '面板预算' }}
                    </span>
                  </div>
                </td>
                <td>
                  <span>{{ b.scope_type }}</span>
                  <div v-if="b.scope_id" class="cp-field-help"><code>{{ b.scope_id }}</code></div>
                </td>
                <td>
                  <div>上限：<strong>{{ formatMoney(b.limit_amount) }}</strong></div>
                  <div class="cp-field-help">
                    实际：{{ formatMoney(b.actual_spend, '暂无') }} · 承诺：{{ formatMoney(b.committed_estimate, '暂无') }}
                  </div>
                  <div v-if="utilizationPercent(b) !== null" class="cp-progress-track" style="margin-top: 6px">
                    <div
                      class="cp-progress-fill"
                      :class="{
                        warn: (utilizationPercent(b) ?? 0) >= 80 && (utilizationPercent(b) ?? 0) < 100,
                        danger: (utilizationPercent(b) ?? 0) >= 100,
                      }"
                      :style="{ width: `${Math.min(100, utilizationPercent(b) ?? 0)}%` }"
                    />
                  </div>
                </td>
                <td>
                  <div class="cp-chip-list">
                    <span
                      v-for="pct in b.alert_percentages"
                      :key="pct"
                      class="cp-badge"
                      :class="triggeredThresholds(b).includes(pct) ? 'cp-badge-danger' : ''"
                    >
                      {{ pct }}%{{ triggeredThresholds(b).includes(pct) ? ' (已触发)' : '' }}
                    </span>
                  </div>
                  <div v-if="b.pause_create_on_exceeded" class="cp-field-help" style="margin-top: 4px; color: var(--cp-warning)">
                    超限暂停新建实例
                  </div>
                </td>
                <td>
                  <div v-if="canEditBudget(b)" class="cp-row-actions">
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :data-testid="`budget-edit-${b.id}`"
                      @click="openEditForm(b)"
                    >
                      编辑
                    </button>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-danger"
                      :data-testid="`budget-delete-${b.id}`"
                      @click="deleteTarget = b"
                    >
                      删除
                    </button>
                  </div>
                  <DisabledActionHint
                    v-else-if="isReadonly"
                    :id="`budget-row-disabled-${b.id}`"
                    :disabled="true"
                    reason="只读角色无权修改或删除预算"
                  />
                  <span v-else class="cp-field-help">只读同步项</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards">
          <article v-for="b in items" :key="`m-${b.id}`" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ b.name }}</strong>
              <span class="cp-badge">{{ b.scope_type }}</span>
            </div>
            <div class="cp-mobile-card-row">
              <span>预算上限</span>
              <strong>{{ formatMoney(b.limit_amount) }}</strong>
            </div>
            <div class="cp-mobile-card-row">
              <span>实际消费</span>
              <span>{{ formatMoney(b.actual_spend, '暂无') }}</span>
            </div>
            <div v-if="canEditBudget(b)" class="cp-row-actions">
              <button type="button" class="cp-btn cp-btn-sm" @click="openEditForm(b)">编辑</button>
              <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" @click="deleteTarget = b">删除</button>
            </div>
          </article>
        </div>

        <div class="cp-row-actions" style="margin-top: 12px; justify-content: flex-end">
          <button type="button" class="cp-btn cp-btn-sm" :disabled="cursorStack.length === 0" @click="prevPage">
            上一页
          </button>
          <button type="button" class="cp-btn cp-btn-sm" :disabled="!pagination?.has_more" @click="nextPage">
            下一页
          </button>
        </div>
      </template>
    </div>

    <ConfirmDangerModal
      :open="Boolean(deleteTarget)"
      mode="destroy"
      title="删除面板预算"
      :resource-name="deleteTarget?.name ?? ''"
      :require-confirm-text="false"
      :requires-reauth="false"
      impact="删除后将停止该预算的百分比告警及超限暂停新建规则。"
      :loading="deleting"
      @close="deleteTarget = null"
      @confirm="confirmDeleteBudget"
    />
  </section>
</template>
