<script setup lang="ts">
import { computed, ref } from 'vue'
import type { ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import {
  copyToClipboard,
  DEFAULT_IAM_POLICY_TEMPLATES,
  IAM_ACTION_REFERENCE_TABLE,
} from '../helpers'

export interface CredentialDraft {
  kind: ApiSchemas['CredentialKind']
  label: string
  access_key_id: string
  secret_access_key: string
  role_arn: string
  source_credential_id: string
  external_id: string
  session_name: string
  session_duration_seconds: number
}

const props = withDefaults(
  defineProps<{
    modelValue: CredentialDraft
    existingCredentials?: ApiSchemas['AccountCredentialItem'][]
    policyTemplates?: {
      readonly_json?: string
      operator_json?: string
      destroy_scoped_json?: string
      trust_policy_json?: string
    }
    idPrefix?: string
  }>(),
  {
    existingCredentials: () => [],
    policyTemplates: undefined,
    idPrefix: 'cred',
  },
)

const emit = defineEmits<{
  'update:modelValue': [value: CredentialDraft]
}>()

const showSecret = ref(false)
const showPolicyGuide = ref(false)
const activePolicyTab = ref<'readonly' | 'operator' | 'destroy_scoped' | 'trust' | 'table'>('readonly')
const copiedKey = ref('')

function patch(updates: Partial<CredentialDraft>) {
  emit('update:modelValue', { ...props.modelValue, ...updates })
}

const resolvedPolicies = computed(() => ({
  readonly_json: props.policyTemplates?.readonly_json || DEFAULT_IAM_POLICY_TEMPLATES.readonly_json,
  operator_json: props.policyTemplates?.operator_json || DEFAULT_IAM_POLICY_TEMPLATES.operator_json,
  destroy_scoped_json:
    props.policyTemplates?.destroy_scoped_json || DEFAULT_IAM_POLICY_TEMPLATES.destroy_scoped_json,
  trust_policy_json:
    props.policyTemplates?.trust_policy_json || DEFAULT_IAM_POLICY_TEMPLATES.trust_policy_json,
}))

const activeJson = computed(() => {
  if (activePolicyTab.value === 'readonly') return resolvedPolicies.value.readonly_json
  if (activePolicyTab.value === 'operator') return resolvedPolicies.value.operator_json
  if (activePolicyTab.value === 'destroy_scoped') return resolvedPolicies.value.destroy_scoped_json
  return resolvedPolicies.value.trust_policy_json
})

async function handleCopyJson(label: string, text: string) {
  await copyToClipboard(text)
  copiedKey.value = label
  setTimeout(() => {
    if (copiedKey.value === label) copiedKey.value = ''
  }, 1500)
}
</script>

<template>
  <div class="cp-form-stack">
    <div class="cp-field-group">
      <label>凭据接入模式</label>
      <div class="cp-segmented cp-cred-mode-switch" role="tablist" aria-label="AWS 凭据接入方式">
        <button
          type="button"
          role="tab"
          :aria-selected="modelValue.kind === 'access_key'"
          class="cp-segmented-btn"
          :class="{ 'is-active': modelValue.kind === 'access_key', active: modelValue.kind === 'access_key' }"
          data-testid="cred-mode-access-key"
          @click="patch({ kind: 'access_key' })"
        >
          Access Key (AK/SK)
        </button>
        <button
          type="button"
          role="tab"
          :aria-selected="modelValue.kind === 'assume_role'"
          class="cp-segmented-btn"
          :class="{ 'is-active': modelValue.kind === 'assume_role', active: modelValue.kind === 'assume_role' }"
          data-testid="cred-mode-assume-role"
          @click="patch({ kind: 'assume_role' })"
        >
          IAM Role + STS AssumeRole
        </button>
      </div>
    </div>

    <div class="cp-field-group">
      <label :for="`${idPrefix}-label`">凭据备注标签</label>
      <input
        :id="`${idPrefix}-label`"
        type="text"
        class="cp-input"
        :value="modelValue.label"
        placeholder="例如：主控只读角色 / Lightsail 运维密钥"
        @input="patch({ label: ($event.target as HTMLInputElement).value })"
      />
    </div>

    <template v-if="modelValue.kind === 'access_key'">
      <div class="cp-grid-2" data-testid="access-key-fields">
        <div class="cp-field-group">
          <label :for="`${idPrefix}-ak`">Access Key ID *</label>
          <input
            :id="`${idPrefix}-ak`"
            type="text"
            class="cp-input cp-mono"
            autocomplete="off"
            :value="modelValue.access_key_id"
            placeholder="AKIA..."
            required
            @input="patch({ access_key_id: ($event.target as HTMLInputElement).value })"
          />
        </div>
        <div class="cp-field-group">
          <label :for="`${idPrefix}-sk`">Secret Access Key *</label>
          <div class="cp-cred-secret-wrap">
            <input
              :id="`${idPrefix}-sk`"
              :type="showSecret ? 'text' : 'password'"
              class="cp-input cp-mono cp-cred-secret-input"
              autocomplete="new-password"
              :value="modelValue.secret_access_key"
              placeholder="保存后将以 AES-256-GCM 加密存储"
              required
              @input="patch({ secret_access_key: ($event.target as HTMLInputElement).value })"
            />
            <button
              type="button"
              class="cp-cred-eye-btn"
              :aria-label="showSecret ? '隐藏 Secret Access Key' : '显示 Secret Access Key'"
              :aria-pressed="showSecret"
              :data-testid="`${idPrefix}-sk-toggle`"
              @click="showSecret = !showSecret"
            >
              <CpIcon :name="showSecret ? 'close' : 'eye'" :size="18" />
            </button>
          </div>
        </div>
      </div>
      <p class="cp-field-help">
        保存前将通过只读 <code>sts:GetCallerIdentity</code> 核验实际 AWS 账号 ID，并在界面脱敏展示。
      </p>
    </template>

    <template v-else>
      <div class="cp-grid-2" data-testid="assume-role-fields">
        <div class="cp-field-group cp-cred-full-span">
          <label :for="`${idPrefix}-role-arn`">目标 Role ARN *</label>
          <input
            :id="`${idPrefix}-role-arn`"
            type="text"
            class="cp-input cp-mono"
            :value="modelValue.role_arn"
            placeholder="arn:aws:iam::123456789012:role/cloudpilot-controller"
            required
            @input="patch({ role_arn: ($event.target as HTMLInputElement).value })"
          />
        </div>
        <div class="cp-field-group">
          <label :for="`${idPrefix}-source-cred`">源凭据引用（留空则使用部署工作负载角色）</label>
          <select
            v-if="existingCredentials.length > 0"
            :id="`${idPrefix}-source-cred`"
            class="cp-select"
            :value="modelValue.source_credential_id"
            @change="patch({ source_credential_id: ($event.target as HTMLSelectElement).value })"
          >
            <option value="">部署环境工作负载角色（Workload Role）</option>
            <option
              v-for="cred in existingCredentials"
              :key="cred.id"
              :value="cred.id"
            >
              {{ cred.label }} ({{ cred.masked_identity }})
            </option>
          </select>
          <input
            v-else
            :id="`${idPrefix}-source-cred`"
            type="text"
            class="cp-input"
            :value="modelValue.source_credential_id"
            placeholder="留空默认使用部署环境工作负载角色"
            @input="patch({ source_credential_id: ($event.target as HTMLInputElement).value })"
          />
        </div>
        <div class="cp-field-group">
          <label :for="`${idPrefix}-external-id`">External ID（推荐填写以防范混淆代理人）</label>
          <input
            :id="`${idPrefix}-external-id`"
            type="text"
            class="cp-input cp-mono"
            :value="modelValue.external_id"
            placeholder="例如：cp-ext-2026-prod"
            @input="patch({ external_id: ($event.target as HTMLInputElement).value })"
          />
        </div>
        <div class="cp-field-group">
          <label :for="`${idPrefix}-session-name`">STS 会话名称 (RoleSessionName)</label>
          <input
            :id="`${idPrefix}-session-name`"
            type="text"
            class="cp-input"
            :value="modelValue.session_name"
            placeholder="cloudpilot-session"
            @input="patch({ session_name: ($event.target as HTMLInputElement).value })"
          />
        </div>
        <div class="cp-field-group">
          <label :for="`${idPrefix}-ttl`">STS 临时会话有效期（900–3600 秒）</label>
          <input
            :id="`${idPrefix}-ttl`"
            type="number"
            min="900"
            max="3600"
            step="60"
            class="cp-input cp-num"
            :value="modelValue.session_duration_seconds"
            @input="patch({ session_duration_seconds: Number(($event.target as HTMLInputElement).value) || 3600 })"
          />
        </div>
      </div>
      <p class="cp-field-help">
        临时凭证仅保存在内存，到期前合并刷新；若 AssumeRole 失败绝不回退到权限更大的源身份。
      </p>
    </template>

    <div class="cp-notice-box cp-notice-primary">
      <div class="cp-access-header" style="align-items: center;">
        <span>可部署最小权限 IAM JSON、STS Trust Policy 与动作权限映射表</span>
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          data-testid="toggle-iam-policy-viewer"
          @click="showPolicyGuide = !showPolicyGuide"
        >
          {{ showPolicyGuide ? '收起 IAM 策略模板' : '查看/复制 IAM 策略 JSON' }}
        </button>
      </div>

      <div v-if="showPolicyGuide" style="margin-top: 12px;" data-testid="iam-policy-viewer">
        <div class="cp-tabs-underline" role="tablist" aria-label="IAM 策略模板">
          <button
            type="button"
            role="tab"
            :aria-selected="activePolicyTab === 'readonly'"
            class="cp-tab-underline"
            :class="{ 'is-active': activePolicyTab === 'readonly' }"
            @click="activePolicyTab = 'readonly'"
          >
            只读发现 JSON
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="activePolicyTab === 'operator'"
            class="cp-tab-underline"
            :class="{ 'is-active': activePolicyTab === 'operator' }"
            @click="activePolicyTab = 'operator'"
          >
            创建/运维 JSON
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="activePolicyTab === 'destroy_scoped'"
            class="cp-tab-underline"
            :class="{ 'is-active': activePolicyTab === 'destroy_scoped' }"
            @click="activePolicyTab = 'destroy_scoped'"
          >
            受限自动销毁 JSON
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="activePolicyTab === 'trust'"
            class="cp-tab-underline"
            :class="{ 'is-active': activePolicyTab === 'trust' }"
            @click="activePolicyTab = 'trust'"
          >
            STS Trust Policy
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="activePolicyTab === 'table'"
            class="cp-tab-underline"
            :class="{ 'is-active': activePolicyTab === 'table' }"
            @click="activePolicyTab = 'table'"
          >
            动作与拒绝行为表
          </button>
        </div>

        <div v-if="activePolicyTab !== 'table'" style="margin-top: 10px;">
          <div style="display: flex; justify-content: flex-end; margin-bottom: 6px;">
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              data-testid="copy-iam-json-btn"
              @click="handleCopyJson(activePolicyTab, activeJson)"
            >
              <CpIcon :name="copiedKey === activePolicyTab ? 'check' : 'copy'" :size="14" />
              <span>{{ copiedKey === activePolicyTab ? '已复制' : '复制策略 JSON' }}</span>
            </button>
          </div>
          <pre class="cp-code-box" data-testid="iam-policy-json-code">{{ activeJson }}</pre>
        </div>

        <div v-else style="margin-top: 10px;" class="cp-form-stack" data-testid="iam-action-reference-panel">
          <div class="cp-table-card">
            <div class="cp-table-wrap">
              <table class="cp-table">
                <thead>
                  <tr>
                    <th>动作</th>
                    <th>API</th>
                    <th>资源类型</th>
                    <th>IAM 权限</th>
                    <th>拒绝时行为</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="row in IAM_ACTION_REFERENCE_TABLE" :key="row.apiName">
                    <td>{{ row.action }}</td>
                    <td><code>{{ row.apiName }}</code></td>
                    <td>{{ row.resourceType }}</td>
                    <td><code>{{ row.iamPermission }}</code></td>
                    <td>{{ row.denyBehavior }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <div class="cp-mobile-cards" data-testid="iam-action-reference-mobile-cards">
            <div v-for="row in IAM_ACTION_REFERENCE_TABLE" :key="`m:${row.apiName}`" class="cp-mobile-card">
              <div class="cp-mobile-card-row">
                <strong>{{ row.action }}</strong>
                <span class="cp-badge">{{ row.resourceType }}</span>
              </div>
              <div class="cp-field-help">
                API：<code class="cp-mono">{{ row.apiName }}</code>
              </div>
              <div class="cp-field-help">
                IAM 权限：<code class="cp-mono">{{ row.iamPermission }}</code>
              </div>
              <div class="cp-field-help">
                拒绝时行为：{{ row.denyBehavior }}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.cp-cred-mode-switch {
  width: 100%;
}

.cp-cred-mode-switch .cp-segmented-btn {
  flex: 1;
}

.cp-cred-full-span {
  grid-column: 1 / -1;
}

.cp-cred-secret-wrap {
  position: relative;
  display: flex;
  align-items: center;
}

.cp-cred-secret-input {
  padding-right: 44px;
}

.cp-cred-eye-btn {
  position: absolute;
  right: 4px;
  width: 36px;
  height: 36px;
  border: 0;
  border-radius: 10px;
  background: transparent;
  color: var(--cp-text-muted);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}

.cp-cred-eye-btn:hover {
  background: var(--cp-surface-hover);
  color: var(--cp-text);
}
</style>
