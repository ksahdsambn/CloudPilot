<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import AccessModal from '../components/AccessModal.vue'
import CredentialFormFields, { type CredentialDraft } from '../components/CredentialFormFields.vue'
import PermissionMatrix from '../components/PermissionMatrix.vue'
import { accessApi, acquireConfirmationToken } from '../api'
import '../access.css'
import { canonicalCredentialDigestValue, COMMON_LIGHTSAIL_REGIONS, defaultGrantActionsForCanCreate, formatUtcDateTime } from '../helpers'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const isAdmin = computed(() => auth.isSuperAdmin.value)
const accountId = computed(() => String(route.params.id || ''))

const loading = ref(true)
const refreshing = ref(false)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const account = ref<ApiSchemas['CloudAccount'] | null>(null)
const regions = ref<ApiSchemas['AccountRegionInfo'][]>([])
const syncStatus = ref<ApiSchemas['AccountSyncStatus'] | null>(null)

// Admin-only datasets
const credentials = ref<ApiSchemas['AccountCredentialItem'][]>([])
const permissionsSummary = ref<ApiSchemas['AccountPermissionsSummary'] | null>(null)
const grants = ref<ApiSchemas['AccountGrant'][]>([])
const users = ref<ApiSchemas['UserProfile'][]>([])

const activeTab = ref<'regions' | 'credentials' | 'permissions' | 'grants'>('regions')

// Test credential result
const lastTestResult = ref<ApiSchemas['CredentialTestResult'] | null>(null)
const testingCredId = ref<string | null>(null)

// Add / Rotate Credential modal
const credModalOpen = ref(false)
const credModalMode = ref<'add' | 'rotate'>('add')
const rotatingCredId = ref<string | null>(null)
const credBusy = ref(false)
const credDraft = ref<CredentialDraft>({
  kind: 'access_key',
  label: '',
  access_key_id: '',
  secret_access_key: '',
  role_arn: '',
  source_credential_id: '',
  external_id: '',
  session_name: 'cloudpilot-session',
  session_duration_seconds: 3600,
})

// Grant editor
const grantForm = reactive({
  user_id: '',
  allowed_regions: [] as string[],
  can_create: true,
})
const grantBusy = ref(false)

// Danger confirm modal
const dangerOpen = ref(false)
const dangerTitle = ref('')
const dangerResourceName = ref('')
const dangerImpact = ref('')
const dangerRequireText = ref(false)
const dangerBusy = ref(false)
const pendingDangerFn = ref<(() => Promise<void>) | null>(null)

function syncProgressBadge(status: ApiSchemas['RegionSyncProgress']['status']) {
  if (status === 'succeeded') return { label: '✓ 成功', cls: 'cp-badge cp-badge-success' }
  if (status === 'failed') return { label: '✕ 失败', cls: 'cp-badge cp-badge-danger' }
  if (status === 'running') return { label: '↻ 同步中', cls: 'cp-badge cp-badge-primary' }
  return { label: '待同步', cls: 'cp-badge' }
}

function credStatusBadge(status: ApiSchemas['AccountCredentialItem']['status']) {
  if (status === 'active') return { label: '✓ 有效', cls: 'cp-badge cp-badge-success' }
  if (status === 'invalid') return { label: '✕ 失效', cls: 'cp-badge cp-badge-danger' }
  return { label: '已停用', cls: 'cp-badge cp-badge-warning' }
}

async function loadAll(isManualRefresh = false) {
  if (isManualRefresh) refreshing.value = true
  else loading.value = true
  localError.value = null

  try {
    const [acc, regList, sync] = await Promise.all([
      accessApi.getAccount(accountId.value),
      accessApi.listAccountRegions(accountId.value),
      accessApi.getAccountSyncStatus(accountId.value),
    ])
    account.value = acc
    regions.value = regList
    syncStatus.value = sync

    if (isAdmin.value) {
      const [creds, perms, grantList, userList] = await Promise.all([
        accessApi.listAccountCredentials(accountId.value),
        accessApi.getAccountPermissions(accountId.value),
        accessApi.listAccountGrants(accountId.value),
        accessApi.listUsers({ limit: 100 }),
      ])
      credentials.value = creds
      permissionsSummary.value = perms
      grants.value = grantList
      users.value = userList.items
    }
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
    refreshing.value = false
  }
}

async function handleSyncRegions(regionList?: string[], fullReconcile = false) {
  if (!isAdmin.value) return
  localError.value = null
  try {
    const res = await accessApi.syncAccount(accountId.value, {
      regions: regionList,
      full_reconcile: fullReconcile,
    })
    notice.value = regionList?.length
      ? `已重新提交区域 ${regionList.join(', ')} 同步任务（Job: ${res.job_id || 'queued'}）。`
      : `已提交全区同步任务（Job: ${res.job_id || 'queued'}）。`
    await loadAll(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function handleTestCredential(cred: ApiSchemas['AccountCredentialItem']) {
  testingCredId.value = cred.id
  localError.value = null
  try {
    const res = await accessApi.testAccountCredential(accountId.value, cred.id)
    lastTestResult.value = res
    if (permissionsSummary.value && res.permissions.length > 0) {
      permissionsSummary.value = {
        ...permissionsSummary.value,
        checks: res.permissions,
      }
    }
    notice.value = res.valid
      ? `凭据「${cred.label}」只读 GetCallerIdentity 验证通过（Caller ARN: ${res.caller_arn}）。`
      : `凭据「${cred.label}」验证未通过，请检查权限与状态。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    testingCredId.value = null
  }
}

function openAddCredModal() {
  credModalMode.value = 'add'
  rotatingCredId.value = null
  credDraft.value = {
    kind: 'access_key',
    label: '',
    access_key_id: '',
    secret_access_key: '',
    role_arn: '',
    source_credential_id: '',
    external_id: '',
    session_name: 'cloudpilot-session',
    session_duration_seconds: 3600,
  }
  credModalOpen.value = true
}

function openRotateCredModal(cred: ApiSchemas['AccountCredentialItem']) {
  credModalMode.value = 'rotate'
  rotatingCredId.value = cred.id
  credDraft.value = {
    kind: cred.kind,
    label: cred.label,
    access_key_id: '',
    secret_access_key: '',
    role_arn: '',
    source_credential_id: '',
    external_id: '',
    session_name: 'cloudpilot-session',
    session_duration_seconds: 3600,
  }
  credModalOpen.value = true
}

async function handleSaveCredential() {
  credBusy.value = true
  localError.value = null
  try {
    const c = credDraft.value
    const payload: ApiSchemas['CredentialPayload'] =
      c.kind === 'access_key'
        ? {
            kind: 'access_key',
            label: c.label.trim() || 'AccessKey 凭据',
            access_key_id: c.access_key_id.trim(),
            secret_access_key: c.secret_access_key.trim(),
            session_duration_seconds: 3600,
          }
        : {
            kind: 'assume_role',
            label: c.label.trim() || 'STS AssumeRole 凭据',
            role_arn: c.role_arn.trim(),
            source_credential_id: c.source_credential_id.trim() || null,
            external_id: c.external_id.trim() || null,
            session_name: c.session_name.trim() || 'cloudpilot-session',
            session_duration_seconds: c.session_duration_seconds || 3600,
          }

    const action = credModalMode.value === 'rotate' ? 'credential.rotate' : 'credential.add'
    const credTarget =
      credModalMode.value === 'rotate' && rotatingCredId.value
        ? `${accountId.value}:${rotatingCredId.value}`
        : accountId.value
    const token = await acquireConfirmationToken({
      action,
      actionLabel: credModalMode.value === 'rotate' ? '轮换 AWS 凭据' : '新增 AWS 凭据',
      resources: [{ resource_type: 'account', resource_id: accountId.value, generation: 1 }],
      params: {
        action,
        target: credTarget,
        params: canonicalCredentialDigestValue(payload),
      },
    })
    if (!token) return

    if (credModalMode.value === 'rotate' && rotatingCredId.value) {
      const updated = await accessApi.rotateAccountCredential(
        accountId.value,
        rotatingCredId.value,
        payload,
        token,
      )
      credentials.value = credentials.value.map((item) => (item.id === updated.id ? updated : item))
      notice.value = `凭据「${updated.label}」已验证并轮换至版本 v${updated.version}。`
    } else {
      const created = await accessApi.addAccountCredential(accountId.value, payload, token)
      credentials.value = [...credentials.value, created]
      notice.value = `已为账号新增凭据「${created.label}」。`
    }
    credModalOpen.value = false
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    credBusy.value = false
  }
}

function requestDisableCredential(cred: ApiSchemas['AccountCredentialItem']) {
  dangerTitle.value = '停用云账号凭据'
  dangerResourceName.value = cred.label
  dangerImpact.value =
    '停用后将立即销毁相关 STS 临时会话缓存并拒绝新调用；已提交云端的变更将标记为待核验，已有实例继续产生云端费用。'
  dangerRequireText.value = false
  pendingDangerFn.value = async () => {
    const token = await acquireConfirmationToken({
      action: 'credential.disable',
      actionLabel: `停用凭据「${cred.label}」`,
      resources: [{ resource_type: 'credential', resource_id: cred.id, generation: cred.version }],
      params: {
        action: 'credential.disable',
        target: `${accountId.value}:${cred.id}`,
        params: {},
      },
    })
    if (!token) return
    const updated = await accessApi.disableAccountCredential(accountId.value, cred.id, token)
    credentials.value = credentials.value.map((c) => (c.id === updated.id ? updated : c))
    notice.value = `已停用凭据「${updated.label}」。`
  }
  dangerOpen.value = true
}

function requestDeleteCredential(cred: ApiSchemas['AccountCredentialItem']) {
  dangerTitle.value = '永久删除云账号凭据'
  dangerResourceName.value = cred.label
  dangerImpact.value = '删除前后端将检查关联依赖；若此为唯一有效凭据，该账号将无法同步或操作云端实例。'
  dangerRequireText.value = true
  pendingDangerFn.value = async () => {
    const token = await acquireConfirmationToken({
      action: 'credential.delete',
      actionLabel: `删除凭据「${cred.label}」`,
      resources: [{ resource_type: 'credential', resource_id: cred.id, generation: cred.version }],
      params: {
        action: 'credential.delete',
        target: `${accountId.value}:${cred.id}`,
        params: {},
      },
    })
    if (!token) return
    await accessApi.deleteAccountCredential(accountId.value, cred.id, token)
    credentials.value = credentials.value.filter((c) => c.id !== cred.id)
    notice.value = `已删除凭据「${cred.label}」。`
  }
  dangerOpen.value = true
}

function requestDeleteAccount() {
  if (!account.value) return
  dangerTitle.value = '删除云账号绑定'
  dangerResourceName.value = account.value.alias
  dangerImpact.value = '将检查现存托管实例与任务依赖；仅解绑面板管理关系，不会自动销毁 AWS 云端实例。'
  dangerRequireText.value = true
  pendingDangerFn.value = async () => {
    const token = await acquireConfirmationToken({
      action: 'account.delete',
      actionLabel: `删除云账号「${account.value?.alias}」`,
      resources: [{ resource_type: 'account', resource_id: accountId.value, generation: 1 }],
      params: { account_id: accountId.value },
    })
    if (!token) return
    await accessApi.deleteAccount(accountId.value, token)
    await router.push('/accounts')
  }
  dangerOpen.value = true
}

function toggleGrantRegion(regId: string) {
  const idx = grantForm.allowed_regions.indexOf(regId)
  if (idx >= 0) grantForm.allowed_regions.splice(idx, 1)
  else grantForm.allowed_regions.push(regId)
}

async function handleSaveGrant() {
  if (!grantForm.user_id) return
  grantBusy.value = true
  localError.value = null
  try {
    const body: ApiSchemas['PutAccountGrantRequest'] = {
      allowed_regions: [...grantForm.allowed_regions],
      can_create: grantForm.can_create,
    }
    const token = await acquireConfirmationToken({
      action: 'put_account_grant',
      actionLabel: '修改用户云账号授权',
      resources: [
        { resource_type: 'account', resource_id: accountId.value, generation: 1 },
        { resource_type: 'user', resource_id: grantForm.user_id, generation: 1 },
      ],
      params: {
        action: 'put_account_grant',
        target: `${accountId.value}/${grantForm.user_id}`,
        params: {
          allowed_regions: [...grantForm.allowed_regions],
          can_create: grantForm.can_create,
          allowed_actions: defaultGrantActionsForCanCreate(grantForm.can_create),
          allowed_bundles: null,
          allowed_blueprints: null,
          expires_at: null,
        },
      },
    })
    if (!token) return
    const saved = await accessApi.putAccountGrant(accountId.value, grantForm.user_id, body, token)
    const idx = grants.value.findIndex((g) => g.user_id === saved.user_id)
    if (idx >= 0) grants.value[idx] = saved
    else grants.value = [...grants.value, saved]
    notice.value = `已保存用户 ${saved.user_id} 的账号使用权与区域授权。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    grantBusy.value = false
  }
}

function requestRevokeGrant(grant: ApiSchemas['AccountGrant']) {
  dangerTitle.value = '撤销用户云账号使用权'
  dangerResourceName.value = grant.user_id
  dangerImpact.value = '撤销后该用户无法再在此账号下创建或管理新资源。'
  dangerRequireText.value = false
  pendingDangerFn.value = async () => {
    const token = await acquireConfirmationToken({
      action: 'revoke_account_grant',
      actionLabel: `撤销用户 ${grant.user_id} 的云账号授权`,
      resources: [
        { resource_type: 'account', resource_id: accountId.value, generation: 1 },
        { resource_type: 'user', resource_id: grant.user_id, generation: 1 },
      ],
      params: {
        action: 'revoke_account_grant',
        target: `${accountId.value}/${grant.user_id}`,
        params: {},
      },
    })
    if (!token) return
    await accessApi.revokeAccountGrant(accountId.value, grant.user_id, token)
    grants.value = grants.value.filter((g) => g.user_id !== grant.user_id)
    notice.value = `已撤销用户 ${grant.user_id} 的账号授权。`
  }
  dangerOpen.value = true
}

async function executeDangerConfirm() {
  if (!pendingDangerFn.value) return
  dangerBusy.value = true
  localError.value = null
  try {
    await pendingDangerFn.value()
    dangerOpen.value = false
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    dangerBusy.value = false
  }
}

function usernameForId(uid: string): string {
  return users.value.find((u) => u.id === uid)?.username || uid
}

onMounted(() => {
  void loadAll(false)
})
</script>

<template>
  <section class="cp-access-page" aria-label="云账号详情">
    <header class="cp-access-header">
      <div class="cp-access-title-group">
        <span class="cp-badge cp-badge-primary">云账号详情 · AWS-01 / AWS-02</span>
        <h1>{{ account ? account.alias : '云账号详情' }}</h1>
        <p class="cp-access-subtitle" v-if="account">
          <span v-if="isAdmin">AWS Account ID: <code>{{ account.aws_account_id }}</code> · </span>
          最近全量同步：{{ formatUtcDateTime(syncStatus?.last_full_sync_at || account.last_synced_at) }}
        </p>
      </div>
      <div class="cp-access-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="账号状态" />
        <button
          type="button"
          class="cp-btn cp-btn-sm"
          :disabled="refreshing"
          data-testid="account-manual-refresh-btn"
          @click="loadAll(true)"
        >
          {{ refreshing ? '刷新中…' : '手动刷新' }}
        </button>
        <button
          v-if="isAdmin"
          type="button"
          class="cp-btn cp-btn-sm cp-btn-primary"
          data-testid="account-full-sync-btn"
          @click="handleSyncRegions(undefined, true)"
        >
          全区同步对账
        </button>
        <router-link to="/accounts" class="cp-btn cp-btn-sm">返回列表</router-link>
      </div>
    </header>

    <ErrorBanner :error="localError" @dismiss="localError = null" />
    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" data-testid="account-detail-notice">
      {{ notice }}
    </div>

    <div v-if="loading" class="cp-card cp-form-stack" role="status">
      <div class="cp-skeleton-line" style="width: 60%" />
      <div class="cp-skeleton-line" style="width: 85%" />
    </div>

    <div class="cp-form-stack" v-else-if="account">
      <div v-if="!isAdmin" class="cp-notice-box" data-testid="non-admin-account-notice">
        您当前仅可查看已授权的 Lightsail 区域与配额信息；云凭据、9 类 IAM 权限矩阵与用户授权分配仅对超级管理员开放。
      </div>

      <div class="cp-tabs" role="tablist">
        <button
          type="button"
          class="cp-tab-btn"
          :class="{ active: activeTab === 'regions' }"
          data-testid="tab-regions"
          @click="activeTab = 'regions'"
        >
          区域配额与同步进度
        </button>
        <button
          v-if="isAdmin"
          type="button"
          class="cp-tab-btn"
          :class="{ active: activeTab === 'permissions' }"
          data-testid="tab-permissions"
          @click="activeTab = 'permissions'"
        >
          9 类 IAM 权限检测矩阵
        </button>
        <button
          v-if="isAdmin"
          type="button"
          class="cp-tab-btn"
          :class="{ active: activeTab === 'credentials' }"
          data-testid="tab-credentials"
          @click="activeTab = 'credentials'"
        >
          凭据管理 ({{ credentials.length }})
        </button>
        <button
          v-if="isAdmin"
          type="button"
          class="cp-tab-btn"
          :class="{ active: activeTab === 'grants' }"
          data-testid="tab-grants"
          @click="activeTab = 'grants'"
        >
          用户账号授权 ({{ grants.length }})
        </button>
      </div>

      <!-- Tab 1: Regions & Sync Status -->
      <div v-if="activeTab === 'regions'" class="cp-form-stack" data-testid="panel-regions">
        <article v-if="syncStatus" class="cp-card cp-form-stack">
          <div class="cp-access-header" style="align-items: center;">
            <h2 style="margin: 0; font-size: 16px;">逐区域同步状态与失败重试</h2>
            <span class="cp-badge" :class="syncStatus.overall_status === 'idle' ? 'cp-badge-success' : 'cp-badge-warning'">
              总体状态：{{ syncStatus.overall_status }}
            </span>
          </div>

          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>区域</th>
                  <th>同步状态</th>
                  <th>发现实例数</th>
                  <th>最后成功时间 (UTC)</th>
                  <th>失败原因</th>
                  <th v-if="isAdmin">操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="reg in syncStatus.regions" :key="reg.region" :data-testid="`sync-region-row-${reg.region}`">
                  <td><code>{{ reg.region }}</code></td>
                  <td><span :class="syncProgressBadge(reg.status).cls">{{ syncProgressBadge(reg.status).label }}</span></td>
                  <td>{{ reg.discovered_instances ?? '—' }}</td>
                  <td>{{ formatUtcDateTime(reg.last_success_at) }}</td>
                  <td style="color: var(--cp-danger);">{{ reg.failure_reason || '—' }}</td>
                  <td v-if="isAdmin">
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :data-testid="`retry-region-sync-${reg.region}`"
                      @click="handleSyncRegions([reg.region], false)"
                    >
                      重试该区同步
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="cp-mobile-cards">
            <div v-for="reg in syncStatus.regions" :key="`m:${reg.region}`" class="cp-mobile-card">
              <div class="cp-mobile-card-row">
                <code>{{ reg.region }}</code>
                <span :class="syncProgressBadge(reg.status).cls">{{ syncProgressBadge(reg.status).label }}</span>
              </div>
              <div v-if="reg.failure_reason" class="cp-field-error">{{ reg.failure_reason }}</div>
              <button
                v-if="isAdmin"
                type="button"
                class="cp-btn cp-btn-sm"
                @click="handleSyncRegions([reg.region], false)"
              >
                重试同步
              </button>
            </div>
          </div>
        </article>

        <article class="cp-card cp-form-stack">
          <h2 style="margin: 0; font-size: 16px;">区域可用区与 AWS 服务配额</h2>
          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>区域</th>
                  <th>可用区 (AZ)</th>
                  <th>实例使用 / 云端配额</th>
                  <th>静态 IP 使用 / 配额</th>
                  <th>最后同步</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="r in regions" :key="r.region">
                  <td>
                    <strong>{{ r.display_name }}</strong>
                    <div class="cp-field-help"><code>{{ r.region }}</code></div>
                  </td>
                  <td>{{ r.availability_zones.join(', ') }}</td>
                  <td>{{ r.instance_count }} / {{ r.instance_quota ?? '未知' }}</td>
                  <td>{{ r.static_ip_count }} / {{ r.static_ip_quota ?? '未知' }}</td>
                  <td>{{ formatUtcDateTime(r.last_synced_at) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </article>
      </div>

      <!-- Tab 2: 9-Category IAM Permission Matrix -->
      <div v-else-if="activeTab === 'permissions' && isAdmin" class="cp-form-stack" data-testid="panel-permissions">
        <PermissionMatrix v-if="permissionsSummary" :summary="permissionsSummary" />
      </div>

      <!-- Tab 3: Credentials Management -->
      <div v-else-if="activeTab === 'credentials' && isAdmin" class="cp-form-stack" data-testid="panel-credentials">
        <article class="cp-card cp-form-stack">
          <div class="cp-access-header" style="align-items: center;">
            <h2 style="margin: 0; font-size: 16px;">已绑定云凭据（AES-256-GCM 加密存储）</h2>
            <div class="cp-access-actions">
              <button type="button" class="cp-btn cp-btn-sm cp-btn-primary" data-testid="add-cred-btn" @click="openAddCredModal">
                + 新增凭据
              </button>
              <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" data-testid="delete-account-btn" @click="requestDeleteAccount">
                删除云账号
              </button>
            </div>
          </div>

          <div v-if="lastTestResult" class="cp-notice-box cp-notice-primary" data-testid="cred-test-result">
            <strong>最近连接测试结果（{{ formatUtcDateTime(lastTestResult.tested_at) }}）：</strong>
            {{ lastTestResult.valid ? '✓ 身份核验有效' : '✕ 验证失败' }} ·
            Account: <code>{{ lastTestResult.aws_account_id }}</code> ·
            Caller ARN: <code>{{ lastTestResult.caller_arn }}</code>
          </div>

          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>标签 / 模式</th>
                  <th>脱敏身份</th>
                  <th>状态与版本</th>
                  <th>最近核验</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="cred in credentials" :key="cred.id" :data-testid="`cred-row-${cred.id}`">
                  <td>
                    <strong>{{ cred.label }}</strong>
                    <div class="cp-field-help">{{ cred.kind }}</div>
                  </td>
                  <td><code>{{ cred.masked_identity }}</code></td>
                  <td>
                    <span :class="credStatusBadge(cred.status).cls">{{ credStatusBadge(cred.status).label }}</span>
                    <span class="cp-badge" style="margin-left: 6px;">v{{ cred.version }}</span>
                  </td>
                  <td>{{ formatUtcDateTime(cred.last_verified_at) }}</td>
                  <td>
                    <div class="cp-row-actions">
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-primary"
                        :disabled="testingCredId === cred.id"
                        :data-testid="`test-cred-btn-${cred.id}`"
                        @click="handleTestCredential(cred)"
                      >
                        {{ testingCredId === cred.id ? '测试中…' : '测试连接' }}
                      </button>
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm"
                        :data-testid="`rotate-cred-btn-${cred.id}`"
                        @click="openRotateCredModal(cred)"
                      >
                        轮换
                      </button>
                      <button
                        v-if="cred.status !== 'disabled'"
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-warning"
                        :data-testid="`disable-cred-btn-${cred.id}`"
                        @click="requestDisableCredential(cred)"
                      >
                        停用
                      </button>
                      <button
                        type="button"
                        class="cp-btn cp-btn-sm cp-btn-danger"
                        :data-testid="`delete-cred-btn-${cred.id}`"
                        @click="requestDeleteCredential(cred)"
                      >
                        删除
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </article>
      </div>

      <!-- Tab 4: User Grants -->
      <div v-else-if="activeTab === 'grants' && isAdmin" class="cp-form-stack" data-testid="panel-grants">
        <article class="cp-card cp-form-stack">
          <h2 style="margin: 0; font-size: 16px;">分配用户云账号使用权与允许区域</h2>
          <form class="cp-form-stack" @submit.prevent="handleSaveGrant" data-testid="account-grant-form">
            <div class="cp-grid-2">
              <div class="cp-field-group">
                <label for="grant-user">目标用户 *</label>
                <select id="grant-user" v-model="grantForm.user_id" class="cp-select" required>
                  <option value="">请选择用户…</option>
                  <option v-for="u in users" :key="u.id" :value="u.id">
                    {{ u.username }} ({{ u.role }})
                  </option>
                </select>
              </div>
              <div class="cp-field-group">
                <label>创建权限</label>
                <label class="cp-check-label">
                  <input v-model="grantForm.can_create" type="checkbox" />
                  <span>允许在该账号授权区域内创建实例（can_create）</span>
                </label>
              </div>
            </div>
            <div class="cp-field-group">
              <label>允许使用的区域</label>
              <div class="cp-chip-list">
                <label v-for="reg in COMMON_LIGHTSAIL_REGIONS" :key="reg.id" class="cp-check-label" style="font-weight: 400;">
                  <input
                    type="checkbox"
                    :checked="grantForm.allowed_regions.includes(reg.id)"
                    @change="toggleGrantRegion(reg.id)"
                  />
                  <span>{{ reg.id }}</span>
                </label>
              </div>
            </div>
            <div>
              <button
                type="submit"
                class="cp-btn cp-btn-primary"
                :disabled="grantBusy || !grantForm.user_id"
                data-testid="save-grant-btn"
              >
                {{ grantBusy ? '保存中…' : '保存授权（需重认证）' }}
              </button>
            </div>
          </form>

          <div class="cp-table-wrap" style="margin-top: 12px;">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>用户</th>
                  <th>允许区域</th>
                  <th>可创建实例</th>
                  <th>更新时间</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="g in grants" :key="g.user_id">
                  <td><strong>{{ usernameForId(g.user_id) }}</strong></td>
                  <td>{{ g.allowed_regions.join(', ') || '无' }}</td>
                  <td>{{ g.can_create ? '✓ 允许' : '✕ 仅查看/操作已有' }}</td>
                  <td>{{ formatUtcDateTime(g.updated_at) }}</td>
                  <td>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-danger"
                      @click="requestRevokeGrant(g)"
                    >
                      撤销授权
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </article>
      </div>
    </div>

    <!-- Add/Rotate Credential Modal -->
    <AccessModal
      :open="credModalOpen"
      :title="credModalMode === 'rotate' ? '轮换云账号凭据（需核验账号 ID 一致）' : '新增云账号凭据'"
      :wide="true"
      @close="credModalOpen = false"
    >
      <form class="cp-form-stack" @submit.prevent="handleSaveCredential">
        <CredentialFormFields
          v-model="credDraft"
          :existing-credentials="credentials"
          :policy-templates="permissionsSummary?.iam_policy_templates"
          id-prefix="detail-cred"
        />
        <div class="cp-access-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="credModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="credBusy" data-testid="save-cred-btn">
            {{ credBusy ? '提交中…' : '验证身份并保存（需重认证）' }}
          </button>
        </div>
      </form>
    </AccessModal>

    <ConfirmDangerModal
      :open="dangerOpen"
      mode="high_risk"
      :title="dangerTitle"
      :resource-name="dangerResourceName"
      :impact-summary="dangerImpact"
      :require-confirm-text="dangerRequireText"
      :requires-reauth="true"
      :loading="dangerBusy"
      @close="dangerOpen = false"
      @request-reauth="auth.openReauthModal(dangerTitle)"
      @confirm="executeDangerConfirm"
    />
  </section>
</template>
