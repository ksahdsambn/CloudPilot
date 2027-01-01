<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import AccessModal from '../components/AccessModal.vue'
import { accessApi, acquireConfirmationToken } from '../api'
import '../access.css'
import {
  COMMON_TIMEZONES,
  copyToClipboard,
  formatUtcDateTime,
  fromDatetimeLocalValue,
  ROLE_META,
  toDatetimeLocalValue,
  validatePasswordStrength,
} from '../helpers'

const auth = useAuthStore()

const loading = ref(true)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const users = ref<ApiSchemas['UserProfile'][]>([])
const roleFilter = ref<'all' | ApiSchemas['UserRole']>('all')
const statusFilter = ref<'all' | 'active' | 'disabled'>('all')
const searchText = ref('')

// Create user modal
const createOpen = ref(false)
const createBusy = ref(false)
const createForm = reactive({
  username: '',
  email: '',
  display_name: '',
  password: '',
  role: 'member' as ApiSchemas['UserRole'],
  expires_at_local: '',
  timezone: 'Asia/Shanghai',
})

// Quick invite modal (24h default)
const inviteOpen = ref(false)
const inviteBusy = ref(false)
const inviteForm = reactive({
  email: '',
  role: 'member' as ApiSchemas['UserRole'],
  ttl_hours: 24,
  user_expires_at_local: '',
})
const createdInviteResult = ref<ApiSchemas['CreateInvitationResponse'] | null>(null)

// Edit role/expiry modal
const editOpen = ref(false)
const editBusy = ref(false)
const editingUser = ref<ApiSchemas['UserProfile'] | null>(null)
const editForm = reactive({
  display_name: '',
  role: 'member' as ApiSchemas['UserRole'],
  expires_at_local: '',
})

// Disable confirm modal
const disableModalOpen = ref(false)
const disableBusy = ref(false)
const disablingUser = ref<ApiSchemas['UserProfile'] | null>(null)

// One-time admin password reset token modal
const resetTokenModalOpen = ref(false)
const issuedResetToken = ref<{ username: string; token: string; expiresAt: string } | null>(null)

const isAdmin = computed(() => auth.isSuperAdmin.value)
const activeSuperAdminCount = computed(
  () => users.value.filter((u) => u.role === 'super_admin' && !u.disabled).length,
)

function isLastActiveSuperAdmin(user: ApiSchemas['UserProfile']): boolean {
  return user.role === 'super_admin' && !user.disabled && activeSuperAdminCount.value <= 1
}

const filteredUsers = computed(() => {
  const q = searchText.value.trim().toLowerCase()
  return users.value.filter((u) => {
    if (roleFilter.value !== 'all' && u.role !== roleFilter.value) return false
    if (statusFilter.value === 'active' && u.disabled) return false
    if (statusFilter.value === 'disabled' && !u.disabled) return false
    if (q) {
      const hay = `${u.username} ${u.email} ${u.display_name || ''}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
})

const createPasswordCheck = computed(() => validatePasswordStrength(createForm.password))
const canCreateUser = computed(
  () =>
    !createBusy.value &&
    createForm.username.trim().length >= 3 &&
    createForm.email.trim().includes('@') &&
    createPasswordCheck.value.valid,
)

const editRoleDowngradeBlocked = computed(() => {
  if (!editingUser.value) return false
  return isLastActiveSuperAdmin(editingUser.value) && editForm.role !== 'super_admin'
})

async function loadUsers() {
  if (!isAdmin.value) {
    loading.value = false
    return
  }
  loading.value = true
  localError.value = null
  try {
    const res = await accessApi.listUsers({ limit: 100 })
    users.value = res.items
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function handleCreateUser() {
  if (!canCreateUser.value) return
  createBusy.value = true
  localError.value = null
  try {
    const created = await accessApi.createUser({
      username: createForm.username.trim(),
      email: createForm.email.trim(),
      password: createForm.password,
      display_name: createForm.display_name.trim() || undefined,
      role: createForm.role,
      expires_at: fromDatetimeLocalValue(createForm.expires_at_local),
      timezone: createForm.timezone,
    })
    users.value = [created, ...users.value]
    createOpen.value = false
    createForm.username = ''
    createForm.email = ''
    createForm.display_name = ''
    createForm.password = ''
    createForm.expires_at_local = ''
    notice.value = `已创建用户「${created.username}」。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    createBusy.value = false
  }
}

async function handleCreateInvitation() {
  inviteBusy.value = true
  localError.value = null
  try {
    createdInviteResult.value = await accessApi.createInvitation({
      email: inviteForm.email.trim(),
      role: inviteForm.role,
      ttl_hours: inviteForm.ttl_hours || 24,
      user_expires_at: fromDatetimeLocalValue(inviteForm.user_expires_at_local),
    })
    notice.value = `已为 ${inviteForm.email} 生成 24 小时一次性邀请。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    inviteBusy.value = false
  }
}

function openEditModal(user: ApiSchemas['UserProfile']) {
  editingUser.value = user
  editForm.display_name = user.display_name ?? ''
  editForm.role = user.role
  editForm.expires_at_local = toDatetimeLocalValue(user.expires_at)
  editOpen.value = true
}

async function handleSaveEdit() {
  if (!editingUser.value || editRoleDowngradeBlocked.value) return
  editBusy.value = true
  localError.value = null
  try {
    const body: ApiSchemas['UpdateUserRequest'] = {
      display_name: editForm.display_name.trim() || null,
      role: editForm.role,
      expires_at: fromDatetimeLocalValue(editForm.expires_at_local),
    }
    const token = await acquireConfirmationToken({
      action: 'user.update',
      actionLabel: `修改用户「${editingUser.value.username}」角色与有效期`,
      resources: [{ resource_type: 'user', resource_id: editingUser.value.id, generation: 1 }],
      params: body,
    })
    if (!token) return
    const updated = await accessApi.updateUser(editingUser.value.id, body, token)
    users.value = users.value.map((u) => (u.id === updated.id ? updated : u))
    editOpen.value = false
    notice.value = `已更新用户「${updated.username}」的角色与有效期。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    editBusy.value = false
  }
}

function requestDisableUser(user: ApiSchemas['UserProfile']) {
  if (isLastActiveSuperAdmin(user)) return
  disablingUser.value = user
  disableModalOpen.value = true
}

async function confirmDisableUser() {
  if (!disablingUser.value) return
  disableBusy.value = true
  localError.value = null
  try {
    const target = disablingUser.value
    const token = await acquireConfirmationToken({
      action: 'user.disable',
      actionLabel: `禁用用户「${target.username}」`,
      resources: [{ resource_type: 'user', resource_id: target.id, generation: 1 }],
      params: {},
    })
    if (!token) return
    const updated = await accessApi.disableUser(target.id, token)
    users.value = users.value.map((u) => (u.id === updated.id ? updated : u))
    disableModalOpen.value = false
    notice.value = `已禁用用户「${updated.username}」，其全部会话、SSE 订阅与未执行任务已撤销。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    disableBusy.value = false
  }
}

async function handleEnableUser(user: ApiSchemas['UserProfile']) {
  localError.value = null
  try {
    const updated = await accessApi.enableUser(user.id)
    users.value = users.value.map((u) => (u.id === updated.id ? updated : u))
    notice.value = `已重新启用用户「${updated.username}」。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function handleForceLogout(user: ApiSchemas['UserProfile']) {
  localError.value = null
  try {
    const res = await accessApi.forceLogoutUser(user.id)
    notice.value = `已强制下线用户「${user.username}」（撤销 ${res.revoked_sessions ?? 0} 个会话并断开 SSE）。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function handleAdminResetPassword(user: ApiSchemas['UserProfile']) {
  localError.value = null
  try {
    const res = await accessApi.adminResetUserPassword(user.id)
    issuedResetToken.value = {
      username: user.username,
      token: res.reset_token || '',
      expiresAt: res.expires_at || '',
    }
    resetTokenModalOpen.value = true
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

function buildInviteUrl(token: string): string {
  const origin = typeof window !== 'undefined' ? window.location.origin : ''
  return `${origin}/invite/accept?token=${encodeURIComponent(token)}`
}

onMounted(() => {
  void loadUsers()
})
</script>

<template>
  <section class="cp-access-page" aria-label="用户管理与生命周期">
    <header class="cp-access-header">
      <div class="cp-access-title-group">
        <span class="cp-badge cp-badge-primary">身份与访问控制 · ID-01 / ID-02</span>
        <h1>用户管理与生命周期</h1>
        <p class="cp-access-subtitle">
          创建/邀请用户、调整角色与账号有效期、禁用/启用、强制下线及配置多维资源配额。
        </p>
      </div>
      <div class="cp-access-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="用户列表" />
        <router-link to="/users/invitations" class="cp-btn cp-btn-sm">邀请管理</router-link>
        <router-link to="/users/transfers" class="cp-btn cp-btn-sm">所有权转移</router-link>
        <button
          v-if="isAdmin"
          type="button"
          class="cp-btn cp-btn-sm"
          data-testid="open-invite-modal-btn"
          @click="createdInviteResult = null; inviteOpen = true"
        >
          + 发送 24h 邀请
        </button>
        <button
          v-if="isAdmin"
          type="button"
          class="cp-btn cp-btn-sm cp-btn-primary"
          data-testid="open-create-user-btn"
          @click="createOpen = true"
        >
          + 新建用户
        </button>
      </div>
    </header>

    <div v-if="!isAdmin" class="cp-notice-box cp-notice-danger" role="alert" data-testid="users-forbidden-notice">
      当前角色无权访问全局用户管理（仅限超级管理员）。
    </div>

    <div class="cp-form-stack" v-else>
      <ErrorBanner :error="localError" @dismiss="localError = null" />

      <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" data-testid="users-notice">
        {{ notice }}
      </div>

      <div class="cp-card cp-access-header" style="align-items: flex-end;">
        <div class="cp-grid-3" style="flex: 1; min-width: 260px;">
          <div class="cp-field-group">
            <label for="users-search">搜索用户名/邮箱</label>
            <input
              id="users-search"
              v-model="searchText"
              type="search"
              class="cp-input"
              placeholder="输入用户名、邮箱或显示名"
            />
          </div>
          <div class="cp-field-group">
            <label for="users-role-filter">角色筛选</label>
            <select id="users-role-filter" v-model="roleFilter" class="cp-select">
              <option value="all">全部角色</option>
              <option value="super_admin">超级管理员 (super_admin)</option>
              <option value="member">普通用户 (member)</option>
              <option value="readonly">只读用户 (readonly)</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="users-status-filter">状态筛选</label>
            <select id="users-status-filter" v-model="statusFilter" class="cp-select">
              <option value="all">全部状态</option>
              <option value="active">正常可用</option>
              <option value="disabled">已禁用</option>
            </select>
          </div>
        </div>
        <button type="button" class="cp-btn cp-btn-sm" @click="loadUsers">刷新</button>
      </div>

      <div v-if="loading" class="cp-card cp-form-stack" role="status">
        <div class="cp-skeleton-line" style="width: 70%" />
        <div class="cp-skeleton-line" style="width: 90%" />
        <div class="cp-skeleton-line" style="width: 60%" />
      </div>

      <div class="cp-form-stack" v-else>
        <div class="cp-card cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr>
                <th>用户</th>
                <th>角色</th>
                <th>状态</th>
                <th>MFA 绑定</th>
                <th>有效期 (UTC)</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="user in filteredUsers" :key="user.id" :data-testid="`user-row-${user.id}`">
                <td>
                  <strong>{{ user.display_name || user.username }}</strong>
                  <div class="cp-field-help">{{ user.username }} · {{ user.email }}</div>
                </td>
                <td>
                  <span :class="ROLE_META[user.role].badgeClass">{{ ROLE_META[user.role].label }}</span>
                </td>
                <td>
                  <span class="cp-badge" :class="user.disabled ? 'cp-badge-danger' : 'cp-badge-success'">
                    {{ user.disabled ? '✕ 已禁用' : '✓ 正常' }}
                  </span>
                </td>
                <td>
                  <div class="cp-chip-list">
                    <span class="cp-badge" :class="user.totp_enabled ? 'cp-badge-success' : ''">
                      TOTP: {{ user.totp_enabled ? '开' : '关' }}
                    </span>
                    <span class="cp-badge" :class="user.passkey_count > 0 ? 'cp-badge-success' : ''">
                      Passkey: {{ user.passkey_count }}
                    </span>
                  </div>
                </td>
                <td>{{ user.expires_at ? formatUtcDateTime(user.expires_at) : '永久有效' }}</td>
                <td>
                  <div class="cp-row-actions">
                    <router-link
                      :to="`/users/${user.id}`"
                      class="cp-btn cp-btn-sm cp-btn-primary"
                      :data-testid="`user-quota-link-${user.id}`"
                    >
                      配额与详情
                    </router-link>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :data-testid="`edit-user-btn-${user.id}`"
                      @click="openEditModal(user)"
                    >
                      角色/有效期
                    </button>
                    <DisabledActionHint
                      v-if="!user.disabled"
                      :id="`disable-user-${user.id}`"
                      :disabled="isLastActiveSuperAdmin(user)"
                      reason="系统至少需保留一名可登录的超级管理员，不可禁用最后一名超级管理员"
                    >
                      <template #default="{ describedBy }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-danger"
                          :disabled="isLastActiveSuperAdmin(user)"
                          :aria-describedby="describedBy"
                          :data-testid="`disable-user-btn-${user.id}`"
                          @click="requestDisableUser(user)"
                        >
                          禁用
                        </button>
                      </template>
                    </DisabledActionHint>
                    <button
                      v-else
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-primary"
                      :data-testid="`enable-user-btn-${user.id}`"
                      @click="handleEnableUser(user)"
                    >
                      恢复启用
                    </button>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-warning"
                      :data-testid="`force-logout-btn-${user.id}`"
                      @click="handleForceLogout(user)"
                    >
                      强制下线
                    </button>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm"
                      :data-testid="`reset-pw-btn-${user.id}`"
                      @click="handleAdminResetPassword(user)"
                    >
                      重置密码
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="cp-mobile-cards">
          <div v-for="user in filteredUsers" :key="`m:${user.id}`" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ user.display_name || user.username }}</strong>
              <span :class="ROLE_META[user.role].badgeClass">{{ ROLE_META[user.role].label }}</span>
            </div>
            <div class="cp-field-help">{{ user.username }} · {{ user.email }}</div>
            <div class="cp-row-actions">
              <router-link :to="`/users/${user.id}`" class="cp-btn cp-btn-sm cp-btn-primary">
                配额与详情
              </router-link>
              <button type="button" class="cp-btn cp-btn-sm" @click="openEditModal(user)">
                角色/有效期
              </button>
              <button
                v-if="!user.disabled"
                type="button"
                class="cp-btn cp-btn-sm cp-btn-danger"
                :disabled="isLastActiveSuperAdmin(user)"
                @click="requestDisableUser(user)"
              >
                禁用
              </button>
              <button
                v-else
                type="button"
                class="cp-btn cp-btn-sm cp-btn-primary"
                @click="handleEnableUser(user)"
              >
                启用
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Create User Modal -->
    <AccessModal :open="createOpen" title="新建用户" @close="createOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleCreateUser" data-testid="create-user-form">
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="cu-username">用户名 *</label>
            <input id="cu-username" v-model="createForm.username" type="text" class="cp-input" required />
          </div>
          <div class="cp-field-group">
            <label for="cu-email">邮箱 *</label>
            <input id="cu-email" v-model="createForm.email" type="email" class="cp-input" required />
          </div>
        </div>
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="cu-display">显示名称</label>
            <input id="cu-display" v-model="createForm.display_name" type="text" class="cp-input" />
          </div>
          <div class="cp-field-group">
            <label for="cu-role">分配角色 *</label>
            <select id="cu-role" v-model="createForm.role" class="cp-select">
              <option value="member">普通用户 (member)</option>
              <option value="readonly">只读用户 (readonly)</option>
              <option value="super_admin">超级管理员 (super_admin)</option>
            </select>
          </div>
        </div>
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="cu-tz">时区</label>
            <select id="cu-tz" v-model="createForm.timezone" class="cp-select">
              <option v-for="tz in COMMON_TIMEZONES" :key="tz" :value="tz">{{ tz }}</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="cu-exp">到期时间（UTC，可选）</label>
            <input id="cu-exp" v-model="createForm.expires_at_local" type="datetime-local" class="cp-input" />
          </div>
        </div>
        <div class="cp-field-group">
          <label for="cu-pw">初始强密码 *</label>
          <input id="cu-pw" v-model="createForm.password" type="password" class="cp-input" required />
          <p class="cp-field-help">
            强度：{{ createPasswordCheck.label }}
            <span v-if="createForm.password && !createPasswordCheck.valid" style="color: var(--cp-danger);">
              · {{ createPasswordCheck.errors.join('；') }}
            </span>
          </p>
        </div>
        <div class="cp-access-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="createOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="!canCreateUser">
            {{ createBusy ? '创建中…' : '确认创建' }}
          </button>
        </div>
      </form>
    </AccessModal>

    <!-- Invite User Modal (24h expiry) -->
    <AccessModal :open="inviteOpen" title="生成 24 小时一次性邀请链接" @close="inviteOpen = false">
      <div v-if="createdInviteResult" class="cp-notice-box cp-notice-success" data-testid="invite-created-result">
        <p style="margin: 0 0 8px;"><strong>✓ 邀请链接已生成（仅展示一次）：</strong></p>
        <pre class="cp-code-box">{{ buildInviteUrl(createdInviteResult.invite_token) }}</pre>
        <div class="cp-access-actions" style="margin-top: 8px;">
          <button
            type="button"
            class="cp-btn cp-btn-sm"
            @click="copyToClipboard(buildInviteUrl(createdInviteResult.invite_token))"
          >
            复制邀请链接
          </button>
          <button type="button" class="cp-btn cp-btn-sm cp-btn-primary" @click="inviteOpen = false">
            完成
          </button>
        </div>
      </div>

      <form v-else class="cp-form-stack" @submit.prevent="handleCreateInvitation" data-testid="quick-invite-form">
        <div class="cp-field-group">
          <label for="qi-email">受邀人邮箱 *</label>
          <input id="qi-email" v-model="inviteForm.email" type="email" class="cp-input" required />
        </div>
        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="qi-role">授予角色</label>
            <select id="qi-role" v-model="inviteForm.role" class="cp-select">
              <option value="member">普通用户 (member)</option>
              <option value="readonly">只读用户 (readonly)</option>
              <option value="super_admin">超级管理员 (super_admin)</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="qi-ttl">邀请有效期（小时，默认 24）</label>
            <input id="qi-ttl" v-model.number="inviteForm.ttl_hours" type="number" min="1" max="168" class="cp-input" />
          </div>
        </div>
        <div class="cp-field-group">
          <label for="qi-exp">受邀账号到期时间（UTC，可选）</label>
          <input id="qi-exp" v-model="inviteForm.user_expires_at_local" type="datetime-local" class="cp-input" />
        </div>
        <div class="cp-access-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="inviteOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="inviteBusy || !inviteForm.email.includes('@')">
            {{ inviteBusy ? '生成中…' : '生成邀请令牌' }}
          </button>
        </div>
      </form>
    </AccessModal>

    <!-- Edit Role & Expiry Modal -->
    <AccessModal :open="editOpen" title="修改用户角色与有效期" @close="editOpen = false">
      <form v-if="editingUser" class="cp-form-stack" @submit.prevent="handleSaveEdit">
        <div class="cp-field-group">
          <label for="eu-display">显示名称</label>
          <input id="eu-display" v-model="editForm.display_name" type="text" class="cp-input" />
        </div>
        <div class="cp-field-group">
          <label for="eu-role">角色授权</label>
          <select id="eu-role" v-model="editForm.role" class="cp-select">
            <option value="super_admin">超级管理员 (super_admin)</option>
            <option value="member">普通用户 (member)</option>
            <option value="readonly">只读用户 (readonly)</option>
          </select>
          <p v-if="editRoleDowngradeBlocked" class="cp-field-error" role="alert">
            不可降级最后一名活跃超级管理员，系统必须至少保留一名可登录超级管理员。
          </p>
        </div>
        <div class="cp-field-group">
          <label for="eu-exp">账号过期时间（UTC，留空为永不过期）</label>
          <input id="eu-exp" v-model="editForm.expires_at_local" type="datetime-local" class="cp-input" />
        </div>
        <div class="cp-access-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="editOpen = false">取消</button>
          <button
            type="submit"
            class="cp-btn cp-btn-primary"
            :disabled="editBusy || editRoleDowngradeBlocked"
            data-testid="save-user-edit-btn"
          >
            {{ editBusy ? '保存中…' : '完成重认证并保存' }}
          </button>
        </div>
      </form>
    </AccessModal>

    <!-- Disable User Confirmation Modal -->
    <ConfirmDangerModal
      :open="disableModalOpen"
      mode="high_risk"
      title="确认禁用用户账号"
      :resource-name="disablingUser?.username || ''"
      impact-summary="禁用后将立即撤销该用户的所有登录会话、API 令牌、SSE 订阅并取消未执行的自动化操作；其名下云端实例仍持续产生 AWS 费用，需管理员通过所有权转移或回收处理。"
      :require-confirm-text="false"
      :requires-reauth="true"
      :loading="disableBusy"
      @close="disableModalOpen = false"
      @request-reauth="auth.openReauthModal(`禁用用户 ${disablingUser?.username || ''}`)"
      @confirm="confirmDisableUser"
    />

    <!-- Admin Password Reset Token Display -->
    <AccessModal
      :open="resetTokenModalOpen"
      title="已签发 15 分钟一次性密码重置令牌"
      @close="resetTokenModalOpen = false"
    >
      <div v-if="issuedResetToken" class="cp-form-stack">
        <p class="cp-field-help">
          用户：<strong>{{ issuedResetToken.username }}</strong> · 有效期截止：{{ formatUtcDateTime(issuedResetToken.expiresAt) }}
        </p>
        <pre class="cp-code-box">{{ issuedResetToken.token }}</pre>
        <div class="cp-access-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn cp-btn-sm" @click="copyToClipboard(issuedResetToken.token)">
            复制令牌
          </button>
          <button type="button" class="cp-btn cp-btn-sm cp-btn-primary" @click="resetTokenModalOpen = false">
            关闭
          </button>
        </div>
      </div>
    </AccessModal>
  </section>
</template>
