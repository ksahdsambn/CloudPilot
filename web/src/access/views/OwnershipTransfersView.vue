<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import { accessApi, acquireConfirmationToken } from '../api'
import '../access.css'
import { formatUtcDateTime, ROLE_META } from '../helpers'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)

const loading = ref(true)
const previewLoading = ref(false)
const executing = ref(false)
const localError = ref<ApiError | null>(null)

const instances = ref<ApiSchemas['InstanceSummary'][]>([])
const users = ref<ApiSchemas['UserProfile'][]>([])

const selectedInstanceIds = ref<string[]>([])
const targetUserId = ref('')
const mode = ref<'clean_rebuild' | 'in_place_retain'>('clean_rebuild')
const rebindSshKeyId = ref('')
const reason = ref('')

// Isolation verification gate checkboxes (required for in_place_retain, recommended for clean_rebuild)
const isolationGate = reactive({
  oldAccessRevoked: false,
  dataSanitized: false,
  ledgerSplitConfirmed: false,
})

const preview = ref<ApiSchemas['OwnershipTransferPreviewResponse'] | null>(null)
const transferResult = ref<ApiSchemas['OwnershipTransferResponse'] | null>(null)
const confirmOpen = ref(false)

const selectedInstances = computed(() =>
  instances.value.filter((inst) => selectedInstanceIds.value.includes(inst.id)),
)

const sourceOwnersSummary = computed(() => {
  const owners = new Map<string, number>()
  for (const inst of selectedInstances.value) {
    const label = inst.owner_username || inst.owner_user_id || '未知归属'
    owners.set(label, (owners.get(label) || 0) + 1)
  }
  return Array.from(owners.entries()).map(([owner, count]) => `${owner} (${count} 台)`)
})

const targetUser = computed(() => users.value.find((u) => u.id === targetUserId.value) || null)

const canPreview = computed(
  () => !previewLoading.value && selectedInstanceIds.value.length > 0 && targetUserId.value.length > 0,
)

const isolationGatePassed = computed(() => {
  if (mode.value === 'clean_rebuild') {
    return isolationGate.ledgerSplitConfirmed
  }
  return (
    isolationGate.oldAccessRevoked &&
    isolationGate.dataSanitized &&
    isolationGate.ledgerSplitConfirmed
  )
})

const executeBlockReason = computed(() => {
  if (!preview.value) return '请先执行「预览依赖与隔离核验」'
  if (!preview.value.eligible) {
    return preview.value.blockers.join('；') || '前置隔离或依赖核验未通过，禁止交接'
  }
  if (!preview.value.target_quota_sufficient) {
    return '目标用户配额或预算不足，无法接收所选实例'
  }
  if (!isolationGatePassed.value) {
    return mode.value === 'in_place_retain'
      ? '选择原位保留（in_place_retain）时，必须由管理员逐项勾选完成数据清理与访问撤销隔离核验'
      : '请确认账本切分与管理员保护锁保留提示'
  }
  return ''
})

const canExecute = computed(() => !executing.value && executeBlockReason.value === '')

function invalidatePreview() {
  preview.value = null
  isolationGate.oldAccessRevoked = false
  isolationGate.dataSanitized = false
  isolationGate.ledgerSplitConfirmed = false
}

function toggleInstance(id: string) {
  const idx = selectedInstanceIds.value.indexOf(id)
  if (idx >= 0) selectedInstanceIds.value.splice(idx, 1)
  else selectedInstanceIds.value.push(id)
  invalidatePreview()
}

async function loadData() {
  if (!isAdmin.value) {
    loading.value = false
    return
  }
  loading.value = true
  localError.value = null
  try {
    const [instRes, userRes] = await Promise.all([
      accessApi.listInstances({ limit: 100 }),
      accessApi.listUsers({ limit: 100 }),
    ])
    instances.value = instRes.items
    users.value = userRes.items.filter((u) => !u.disabled)
    const validIds = new Set(instRes.items.map((i) => i.id))
    selectedInstanceIds.value = selectedInstanceIds.value.filter((id) => validIds.has(id))
    auth.markDataFresh()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function handlePreview() {
  if (!canPreview.value) return
  previewLoading.value = true
  localError.value = null
  transferResult.value = null
  try {
    preview.value = await accessApi.previewOwnershipTransfer({
      instance_ids: [...selectedInstanceIds.value],
      target_user_id: targetUserId.value,
      mode: mode.value,
    })
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    previewLoading.value = false
  }
}

async function handleExecuteTransfer() {
  if (!canExecute.value) return
  executing.value = true
  localError.value = null
  try {
    const reqBody: ApiSchemas['OwnershipTransferRequest'] = {
      instance_ids: [...selectedInstanceIds.value],
      target_user_id: targetUserId.value,
      mode: mode.value,
      rebind_ssh_key_id: rebindSshKeyId.value.trim() || null,
      reason: reason.value.trim() || null,
    }
    const resources: ApiSchemas['ResourceGenerationRef'][] = selectedInstances.value.map((inst) => ({
      resource_type: 'instance',
      resource_id: inst.id,
      generation: inst.generation,
    }))
    const token = await acquireConfirmationToken({
      action: 'ownership.transfer',
      actionLabel: `转移 ${selectedInstanceIds.value.length} 台实例所有权至 ${targetUser.value?.username || targetUserId.value}`,
      resources,
      params: {
        target_user_id: reqBody.target_user_id,
        mode: reqBody.mode,
        rebind_ssh_key_id: reqBody.rebind_ssh_key_id ?? null,
        reason: reqBody.reason ?? null,
      },
    })
    if (!token) return
    transferResult.value = await accessApi.executeOwnershipTransfer(reqBody, token)
    confirmOpen.value = false
    invalidatePreview()
    selectedInstanceIds.value = []
    await loadData()
    auth.announceStatus('所有权转移已完成，旧排程已取消并保留管理员保护锁', 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    executing.value = false
  }
}

onMounted(() => {
  void loadData()
})
</script>

<template>
  <section class="cp-page" aria-label="所有权转移向导">
    <PageHeader
      title="所有权转移向导"
      back-to="/users"
      back-label="用户管理"
      breadcrumb="所有权转移"
      subtitle="默认采用干净镜像重建（clean_rebuild），自动取消旧排程与待销毁、保留管理员保护锁并切分账本。"
      :show-search-link="true"
      :show-bell-link="true"
    >
      <template #actions>
        <button type="button" class="cp-btn cp-btn-sm" @click="loadData">
          <CpIcon name="refresh" :size="16" />
          <span>刷新范围</span>
        </button>
      </template>
    </PageHeader>

    <div v-if="!isAdmin" class="cp-notice-box cp-notice-danger" role="alert">
      仅超级管理员可执行跨用户所有权转移。
    </div>

    <div v-else class="cp-form-stack">
      <ErrorBanner :error="localError" @dismiss="localError = null" />

      <div v-if="transferResult" class="cp-notice-box cp-notice-success" data-testid="transfer-completed-banner">
        <strong>✓ 所有权转移已完成（ID: <code class="cp-mono">{{ transferResult.transfer_id }}</code>）</strong>
        <ul style="margin: 6px 0 0; padding-left: 18px;">
          <li>已转移实例：{{ transferResult.transferred_instance_ids.join(', ') }}</li>
          <li>已冻结并取消旧排程：{{ transferResult.revoked_schedule_ids.join(', ') || '无' }}</li>
          <li>已取消待销毁倒计时：{{ transferResult.cancelled_destruction_ids.join(', ') || '无' }}</li>
          <li class="cp-num">完成时间：{{ formatUtcDateTime(transferResult.completed_at) }}</li>
        </ul>
      </div>

      <div v-if="loading" class="cp-skeleton-card" role="status" aria-label="正在加载实例与用户">
        <div class="cp-skeleton-line" style="width: 65%" />
        <div class="cp-skeleton-line" style="width: 85%" />
      </div>

      <div v-else class="cp-form-stack">
        <!-- Step 1: Select Instances, Target User & Mode -->
        <article class="cp-card cp-form-stack" data-testid="transfer-config-card">
          <h2 style="margin: 0; font-size: 18px;">1. 选择待转移实例、接收用户与交接模式</h2>

          <div class="cp-field-group">
            <label>选择需要转移的实例（已选 {{ selectedInstanceIds.length }} 台）</label>
            <div v-if="instances.length === 0" class="cp-notice-box">当前暂无可转移实例。</div>
            <div v-else class="cp-chip-list">
              <label
                v-for="inst in instances"
                :key="inst.id"
                class="cp-card-compact cp-check-label cp-transfer-inst-pill"
              >
                <input
                  type="checkbox"
                  :checked="selectedInstanceIds.includes(inst.id)"
                  :data-testid="`transfer-select-inst-${inst.id}`"
                  @change="toggleInstance(inst.id)"
                />
                <span>
                  <strong>{{ inst.alias || inst.cloud_name }}</strong>
                  <span class="cp-field-help cp-num">
                    ({{ inst.owner_username || inst.owner_user_id }} · {{ inst.region }} · gen {{ inst.generation }})
                  </span>
                </span>
              </label>
            </div>
          </div>

          <div class="cp-grid-2">
            <div class="cp-field-group">
              <label for="tr-target-user">目标接收用户 *</label>
              <select
                id="tr-target-user"
                v-model="targetUserId"
                class="cp-select"
                data-testid="transfer-target-user-select"
                @change="invalidatePreview"
              >
                <option value="">请选择接收用户…</option>
                <option v-for="u in users" :key="u.id" :value="u.id">
                  {{ u.username }} ({{ ROLE_META[u.role].label }})
                </option>
              </select>
            </div>

            <div class="cp-field-group">
              <label for="tr-ssh-key">新用户 SSH 密钥 ID（可选重绑）</label>
              <input
                id="tr-ssh-key"
                v-model="rebindSshKeyId"
                type="text"
                class="cp-input"
                placeholder="例如：sshk_new_owner"
                @input="invalidatePreview"
              />
            </div>
          </div>

          <div class="cp-field-group">
            <label>交接隔离模式</label>
            <div class="cp-grid-2">
              <label class="cp-card-compact cp-check-label" style="cursor: pointer;">
                <input
                  v-model="mode"
                  type="radio"
                  value="clean_rebuild"
                  data-testid="transfer-mode-clean-rebuild"
                  @change="invalidatePreview"
                />
                <div>
                  <strong>clean_rebuild（默认推荐：干净镜像重建）</strong>
                  <div class="cp-field-help">旧盘、快照、启动脚本、日志与原访问密钥留在原归属，确保零残留隔离。</div>
                </div>
              </label>
              <label class="cp-card-compact cp-check-label" style="cursor: pointer;">
                <input
                  v-model="mode"
                  type="radio"
                  value="in_place_retain"
                  data-testid="transfer-mode-in-place"
                  @change="invalidatePreview"
                />
                <div>
                  <strong>in_place_retain（管理员特批：原位保留）</strong>
                  <div class="cp-field-help">须先完成实例内部数据清理与全部访问凭据撤销，并通过下方隔离门禁确认。</div>
                </div>
              </label>
            </div>
          </div>

          <div class="cp-field-group">
            <label for="tr-reason">交接原因与审计备注</label>
            <input
              id="tr-reason"
              v-model="reason"
              type="text"
              class="cp-input"
              placeholder="例如：成员离职交接至新负责人"
              @input="invalidatePreview"
            />
          </div>

          <div>
            <button
              type="button"
              class="cp-btn cp-btn-primary"
              :disabled="!canPreview"
              data-testid="transfer-preview-btn"
              @click="handlePreview"
            >
              {{ previewLoading ? '正在分析依赖…' : '预览依赖与隔离核验' }}
            </button>
          </div>
        </article>

        <!-- Step 2: Side-by-side Source, Target, Generation & Impact Preview -->
        <article v-if="preview" class="cp-card cp-form-stack" data-testid="transfer-preview-card">
          <div class="cp-access-header" style="align-items: center;">
            <h2 style="margin: 0; font-size: 18px;">2. 交接前后对比与隔离验证门禁</h2>
            <div class="cp-chip-list">
              <span class="cp-badge" :class="preview.eligible ? 'cp-badge-success' : 'cp-badge-danger'">
                {{ preview.eligible ? '✓ 满足交接条件' : '✕ 存在阻断项' }}
              </span>
              <span class="cp-badge" :class="preview.target_quota_sufficient ? 'cp-badge-success' : 'cp-badge-danger'">
                {{ preview.target_quota_sufficient ? '✓ 目标用户配额充足' : '✕ 目标用户配额不足' }}
              </span>
            </div>
          </div>

          <!-- Side-by-side Source vs Target vs Generation -->
          <div class="cp-grid-3" data-testid="transfer-side-by-side-summary">
            <div class="cp-notice-box">
              <div class="cp-field-help">来源归属 (Source)</div>
              <strong style="display: block; margin-top: 4px;">
                {{ sourceOwnersSummary.join('、') || '—' }}
              </strong>
            </div>
            <div class="cp-notice-box cp-notice-primary">
              <div class="cp-field-help">目标接收用户 (Target)</div>
              <strong style="display: block; margin-top: 4px;">
                {{ targetUser ? `${targetUser.username} (${ROLE_META[targetUser.role].label})` : targetUserId }}
              </strong>
            </div>
            <div class="cp-notice-box">
              <div class="cp-field-help">锁定代次 (Generation)</div>
              <ul style="margin: 4px 0 0; padding-left: 16px; font-size: 13px;" class="cp-num">
                <li v-for="inst in selectedInstances" :key="inst.id">
                  {{ inst.alias || inst.cloud_name }} · gen {{ inst.generation }}
                </li>
              </ul>
            </div>
          </div>

          <div v-if="preview.blockers.length > 0" class="cp-notice-box cp-notice-danger" data-testid="transfer-blockers">
            <strong>阻断项（无法执行转移）：</strong>
            <ul style="margin: 4px 0 0; padding-left: 18px;">
              <li v-for="b in preview.blockers" :key="b">{{ b }}</li>
            </ul>
          </div>

          <div class="cp-grid-2">
            <div class="cp-notice-box">
              <strong>将自动冻结/取消的旧自动化：</strong>
              <ul style="margin: 4px 0 0; padding-left: 18px;">
                <li>旧定时任务：{{ preview.affected_schedules.join(', ') || '无' }}</li>
                <li>待销毁倒计时：{{ preview.affected_destructions.join(', ') || '无' }}</li>
                <li>将撤回的旧 DDNS 绑定：{{ preview.affected_dns_bindings.join(', ') || '无' }}</li>
              </ul>
            </div>
            <div class="cp-notice-box cp-notice-primary">
              <strong>将保留的管理员锁与隔离资产：</strong>
              <ul style="margin: 4px 0 0; padding-left: 18px;">
                <li>保留管理员锁：{{ preview.preserved_admin_locks.join(', ') || '无' }}</li>
                <li>原归属保留快照：{{ preview.affected_snapshots.join(', ') || '无' }}</li>
                <li>原归属保留磁盘：{{ preview.affected_disks.join(', ') || '无' }}</li>
                <li>静态 IP：{{ preview.affected_static_ips.join(', ') || '无' }}</li>
              </ul>
            </div>
          </div>

          <div v-if="preview.ledger_split_note" class="cp-notice-box cp-notice-warning">
            <strong>账本切分说明：</strong>{{ preview.ledger_split_note }}
          </div>

          <div class="cp-card-compact cp-form-stack" style="background: var(--cp-surface-muted);" data-testid="isolation-gate-box">
            <h3 style="margin: 0; font-size: 14px;">隔离验证确认门禁（Isolation Verification Gate）</h3>
            <label v-if="mode === 'in_place_retain'" class="cp-check-label">
              <input v-model="isolationGate.oldAccessRevoked" type="checkbox" data-testid="gate-access-revoked" />
              <span>已确认原用户的 SSH 密钥、API 令牌、DDNS 绑定与临时凭据全部撤销</span>
            </label>
            <label v-if="mode === 'in_place_retain'" class="cp-check-label">
              <input v-model="isolationGate.dataSanitized" type="checkbox" data-testid="gate-data-sanitized" />
              <span>已确认实例内部敏感数据、启动脚本与日志已完成清理隔离（无法证明隔离时禁止原位保留）</span>
            </label>
            <label class="cp-check-label">
              <input v-model="isolationGate.ledgerSplitConfirmed" type="checkbox" data-testid="gate-ledger-confirmed" />
              <span>已知悉历史用量留在原归属账期，交接后保留管理员保护锁并切分新归属账本</span>
            </label>
          </div>

          <div class="cp-access-actions" style="justify-content: flex-end;">
            <DisabledActionHint
              id="exec-transfer-hint"
              :disabled="!canExecute"
              :reason="executeBlockReason"
            >
              <template #default="{ describedBy }">
                <button
                  type="button"
                  class="cp-btn cp-btn-danger"
                  :disabled="!canExecute"
                  :aria-describedby="describedBy"
                  data-testid="transfer-execute-btn"
                  @click="confirmOpen = true"
                >
                  执行所有权转移（需重认证与确认令牌）
                </button>
              </template>
            </DisabledActionHint>
          </div>
        </article>
      </div>
    </div>

    <ConfirmDangerModal
      :open="confirmOpen"
      mode="high_risk"
      title="确认执行跨用户所有权转移"
      :resource-name="`${selectedInstanceIds.length} 台实例 -> ${targetUser?.username || targetUserId}`"
      :impact-summary="`模式：${mode}。将自动取消旧排程与待销毁倒计时、撤回旧 DNS 绑定、保留管理员保护锁并切分费用账本。`"
      :require-confirm-text="false"
      :requires-reauth="true"
      :loading="executing"
      @close="confirmOpen = false"
      @request-reauth="auth.openReauthModal('执行资源所有权转移')"
      @confirm="handleExecuteTransfer"
    />
  </section>
</template>

<style scoped>
.cp-transfer-inst-pill {
  padding: 10px 14px;
  cursor: pointer;
}
</style>
