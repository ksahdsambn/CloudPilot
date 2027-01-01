<script setup lang="ts">
import { computed, ref } from 'vue'
import type { ApiSchemas } from '@/api/client'
import {
  copyToClipboard,
  DEFAULT_IAM_POLICY_TEMPLATES,
  PERMISSION_CATEGORY_META,
  type PermissionCategory,
  type PermissionCheckStatus,
} from '../helpers'

const props = defineProps<{
  summary: ApiSchemas['AccountPermissionsSummary']
}>()

const selectedCategory = ref<'all' | PermissionCategory>('all')
const activePolicyTab = ref<'readonly_json' | 'operator_json' | 'destroy_scoped_json' | 'trust_policy_json'>('readonly_json')
const copiedTab = ref('')

const categoriesOrdered = computed(() =>
  (Object.keys(PERMISSION_CATEGORY_META) as PermissionCategory[]).sort(
    (a, b) => PERMISSION_CATEGORY_META[a].order - PERMISSION_CATEGORY_META[b].order,
  ),
)

const categorySummaries = computed(() =>
  categoriesOrdered.value.map((cat) => {
    const items = props.summary.checks.filter((c) => c.category === cat)
    const verified = items.filter((c) => c.status === 'verified').length
    const missing = items.filter((c) => c.status === 'missing').length
    const unverified = items.filter((c) => c.status === 'unverified').length
    return {
      category: cat,
      meta: PERMISSION_CATEGORY_META[cat],
      total: items.length,
      verified,
      missing,
      unverified,
    }
  }),
)

const filteredChecks = computed(() => {
  if (selectedCategory.value === 'all') return props.summary.checks
  return props.summary.checks.filter((c) => c.category === selectedCategory.value)
})

function statusBadge(status: PermissionCheckStatus) {
  if (status === 'verified') {
    return { label: '✓ 已验证 (verified)', cls: 'cp-badge cp-badge-success' }
  }
  if (status === 'missing') {
    return { label: '✕ 缺失 (missing)', cls: 'cp-badge cp-badge-danger' }
  }
  return { label: '? 尚未验证 (unverified)', cls: 'cp-badge cp-badge-warning' }
}

const policyTemplates = computed(() => ({
  readonly_json: props.summary.iam_policy_templates.readonly_json || DEFAULT_IAM_POLICY_TEMPLATES.readonly_json,
  operator_json: props.summary.iam_policy_templates.operator_json || DEFAULT_IAM_POLICY_TEMPLATES.operator_json,
  destroy_scoped_json:
    props.summary.iam_policy_templates.destroy_scoped_json || DEFAULT_IAM_POLICY_TEMPLATES.destroy_scoped_json,
  trust_policy_json:
    props.summary.iam_policy_templates.trust_policy_json || DEFAULT_IAM_POLICY_TEMPLATES.trust_policy_json,
}))

async function handleCopy(key: typeof activePolicyTab.value) {
  await copyToClipboard(policyTemplates.value[key])
  copiedTab.value = key
  setTimeout(() => {
    if (copiedTab.value === key) copiedTab.value = ''
  }, 2000)
}
</script>

<template>
  <div class="cp-form-stack" data-testid="permission-matrix">
    <div
      class="cp-notice-box"
      :class="summary.auto_destroy_capable ? 'cp-notice-success' : 'cp-notice-warning'"
      data-testid="auto-destroy-capability-banner"
    >
      <strong>
        {{
          summary.auto_destroy_capable
            ? '✓ 已满足受限自动销毁 IAM 条件'
            : '⚠ 当前凭据未满足自动销毁资源级/命名空间限制，已禁用该账号自动销毁开关'
        }}
      </strong>
      <ul
        v-if="!summary.auto_destroy_capable && summary.auto_destroy_missing_conditions?.length"
        style="margin: 6px 0 0; padding-left: 18px;"
      >
        <li v-for="cond in summary.auto_destroy_missing_conditions" :key="cond">{{ cond }}</li>
      </ul>
    </div>

    <div class="cp-grid-3" data-testid="permission-category-cards">
      <button
        v-for="cat in categorySummaries"
        :key="cat.category"
        type="button"
        class="cp-card cp-cat-card"
        :class="{ active: selectedCategory === cat.category }"
        :data-testid="`perm-cat-${cat.category}`"
        @click="selectedCategory = selectedCategory === cat.category ? 'all' : cat.category"
      >
        <div class="cp-cat-head">
          <strong>{{ cat.meta.label }}</strong>
          <span
            class="cp-badge"
            :class="
              cat.missing > 0
                ? 'cp-badge-danger'
                : cat.unverified > 0
                  ? 'cp-badge-warning'
                  : cat.total > 0
                    ? 'cp-badge-success'
                    : ''
            "
          >
            {{ cat.verified }}/{{ cat.total }}
          </span>
        </div>
        <p class="cp-field-help" style="text-align: left;">{{ cat.meta.description }}</p>
      </button>
    </div>

    <div class="cp-access-header" style="align-items: center;">
      <span class="cp-field-help">
        当前筛选：
        <strong>
          {{
            selectedCategory === 'all'
              ? '全部 9 类权限项'
              : PERMISSION_CATEGORY_META[selectedCategory].label
          }}
        </strong>
      </span>
      <button
        v-if="selectedCategory !== 'all'"
        type="button"
        class="cp-btn cp-btn-sm"
        @click="selectedCategory = 'all'"
      >
        显示全部类别
      </button>
    </div>

    <div class="cp-table-wrap">
      <table class="cp-table">
        <thead>
          <tr>
            <th>权限类别</th>
            <th>操作动作</th>
            <th>AWS API</th>
            <th>资源类型</th>
            <th>IAM 权限要求</th>
            <th>检测状态</th>
            <th>拒绝时降级行为</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in filteredChecks" :key="`${item.category}:${item.api_name}`" :data-testid="`perm-row-${item.category}`">
            <td>{{ PERMISSION_CATEGORY_META[item.category].label }}</td>
            <td>{{ item.action }}</td>
            <td><code>{{ item.api_name }}</code></td>
            <td>{{ item.resource_type }}</td>
            <td><code>{{ item.iam_permission }}</code></td>
            <td>
              <span :class="statusBadge(item.status).cls" :data-testid="`perm-status-${item.status}`">
                {{ statusBadge(item.status).label }}
              </span>
            </td>
            <td>{{ item.deny_behavior }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="cp-mobile-cards">
      <div
        v-for="item in filteredChecks"
        :key="`m:${item.category}:${item.api_name}`"
        class="cp-mobile-card"
      >
        <div class="cp-mobile-card-row">
          <strong>{{ item.action }}</strong>
          <span :class="statusBadge(item.status).cls">{{ statusBadge(item.status).label }}</span>
        </div>
        <div class="cp-field-help">{{ PERMISSION_CATEGORY_META[item.category].label }}</div>
        <div><code>{{ item.iam_permission }}</code></div>
        <div class="cp-field-help">拒绝行为：{{ item.deny_behavior }}</div>
      </div>
    </div>

    <div class="cp-card">
      <h3 style="margin: 0 0 10px; font-size: 15px;">可部署最小权限 IAM / STS Trust 策略 JSON</h3>
      <div class="cp-tabs" role="tablist">
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: activePolicyTab === 'readonly_json' }"
          @click="activePolicyTab = 'readonly_json'"
        >
          只读发现策略
        </button>
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: activePolicyTab === 'operator_json' }"
          @click="activePolicyTab = 'operator_json'"
        >
          运维操作策略
        </button>
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: activePolicyTab === 'destroy_scoped_json' }"
          @click="activePolicyTab = 'destroy_scoped_json'"
        >
          受限自动销毁策略
        </button>
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: activePolicyTab === 'trust_policy_json' }"
          @click="activePolicyTab = 'trust_policy_json'"
        >
          STS 信任策略
        </button>
      </div>
      <div style="display: flex; justify-content: flex-end; margin: 8px 0;">
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          data-testid="matrix-copy-policy-btn"
          @click="handleCopy(activePolicyTab)"
        >
          {{ copiedTab === activePolicyTab ? '已复制 ✓' : '复制 JSON' }}
        </button>
      </div>
      <pre class="cp-code-box">{{ policyTemplates[activePolicyTab] }}</pre>
    </div>
  </div>
</template>

<style scoped>
.cp-cat-card {
  display: flex;
  flex-direction: column;
  gap: 6px;
  cursor: pointer;
  text-align: left;
  transition: border-color 0.15s ease, background-color 0.15s ease;
}
.cp-cat-card.active {
  border-color: var(--cp-primary-border);
  background: var(--cp-primary-bg);
}
.cp-cat-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  width: 100%;
  font-size: 13px;
}
</style>
