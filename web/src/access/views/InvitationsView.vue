<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import { accessApi } from '../api'
import '../access.css'
import {
  copyToClipboard,
  formatUtcDateTime,
  fromDatetimeLocalValue,
  ROLE_META,
} from '../helpers'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)

const loading = ref(true)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const invitations = ref<ApiSchemas['InvitationItem'][]>([])
const creating = ref(false)
const createdInvite = ref<ApiSchemas['CreateInvitationResponse'] | null>(null)
const form = reactive({
  email: '',
  role: 'member' as ApiSchemas['UserRole'],
  ttl_hours: 24,
  user_expires_at_local: '',
})

async function loadInvitations() {
  if (!isAdmin.value) {
    loading.value = false
    return
  }
  loading.value = true
  localError.value = null
  try {
    const res = await accessApi.listInvitations({ limit: 100 })
    invitations.value = res.items
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function handleCreate() {
  creating.value = true
  localError.value = null
  try {
    const res = await accessApi.createInvitation({
      email: form.email.trim(),
      role: form.role,
      ttl_hours: form.ttl_hours || 24,
      user_expires_at: fromDatetimeLocalValue(form.user_expires_at_local),
    })
    createdInvite.value = res
    invitations.value = [res.invitation, ...invitations.value]
    form.email = ''
    form.user_expires_at_local = ''
    notice.value = `已生成发往 ${res.invitation.email} 的单次有效邀请。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    creating.value = false
  }
}

async function handleRevoke(inv: ApiSchemas['InvitationItem']) {
  if (inv.status !== 'pending') return
  localError.value = null
  try {
    const updated = await accessApi.revokeInvitation(inv.id)
    invitations.value = invitations.value.map((i) => (i.id === updated.id ? updated : i))
    notice.value = `已撤销发往 ${updated.email} 的邀请。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

function inviteUrl(token: string): string {
  const origin = typeof window !== 'undefined' ? window.location.origin : ''
  return `${origin}/invite/accept?token=${encodeURIComponent(token)}`
}

function statusBadge(status: ApiSchemas['InvitationItem']['status']) {
  if (status === 'pending') return { label: '待激活', cls: 'cp-badge cp-badge-primary' }
  if (status === 'accepted') return { label: '✓ 已激活', cls: 'cp-badge cp-badge-success' }
  if (status === 'revoked') return { label: '已撤销', cls: 'cp-badge cp-badge-danger' }
  return { label: '已过期', cls: 'cp-badge cp-badge-warning' }
}

onMounted(() => {
  void loadInvitations()
})
</script>

<template>
  <section class="cp-access-page" aria-label="邀请管理">
    <header class="cp-access-header">
      <div class="cp-access-title-group">
        <span class="cp-badge cp-badge-primary">用户生命周期 · 24 小时单次有效</span>
        <h1>邀请管理</h1>
        <p class="cp-access-subtitle">
          生成默认 24 小时单次有效的注册邀请链接，支持随时撤销未消费的邀请。
        </p>
      </div>
      <div class="cp-access-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="邀请列表" />
        <router-link to="/users" class="cp-btn cp-btn-sm">返回用户列表</router-link>
      </div>
    </header>

    <div v-if="!isAdmin" class="cp-notice-box cp-notice-danger" role="alert">
      仅超级管理员可访问邀请管理。
    </div>

    <div class="cp-form-stack" v-else>
      <ErrorBanner :error="localError" @dismiss="localError = null" />
      <div v-if="notice" class="cp-notice-box cp-notice-success" role="status">{{ notice }}</div>

      <article class="cp-card cp-form-stack">
        <h2 style="margin: 0; font-size: 16px;">签发新邀请</h2>
        <form class="cp-grid-3" @submit.prevent="handleCreate" data-testid="create-invitation-form">
          <div class="cp-field-group">
            <label for="inv-new-email">受邀邮箱 *</label>
            <input id="inv-new-email" v-model="form.email" type="email" class="cp-input" required />
          </div>
          <div class="cp-field-group">
            <label for="inv-new-role">预设角色</label>
            <select id="inv-new-role" v-model="form.role" class="cp-select">
              <option value="member">普通用户 (member)</option>
              <option value="readonly">只读用户 (readonly)</option>
              <option value="super_admin">超级管理员 (super_admin)</option>
            </select>
          </div>
          <div class="cp-field-group">
            <label for="inv-new-ttl">有效期（小时，默认 24）</label>
            <input id="inv-new-ttl" v-model.number="form.ttl_hours" type="number" min="1" max="168" class="cp-input" />
          </div>
          <div class="cp-field-group">
            <label for="inv-new-user-exp">用户到期时间（UTC，可选）</label>
            <input id="inv-new-user-exp" v-model="form.user_expires_at_local" type="datetime-local" class="cp-input" />
          </div>
          <div style="display: flex; align-items: flex-end;">
            <button
              type="submit"
              class="cp-btn cp-btn-primary"
              :disabled="creating || !form.email.includes('@')"
              data-testid="create-invitation-btn"
            >
              {{ creating ? '生成中…' : '生成一次性邀请' }}
            </button>
          </div>
        </form>

        <div v-if="createdInvite" class="cp-notice-box cp-notice-warning" data-testid="created-invite-banner">
          <p style="margin: 0 0 6px;">
            <strong>单次有效邀请链接（仅展示这一次，使用后原子失效）：</strong>
          </p>
          <pre class="cp-code-box">{{ inviteUrl(createdInvite.invite_token) }}</pre>
          <div style="margin-top: 8px;">
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              @click="copyToClipboard(inviteUrl(createdInvite.invite_token))"
            >
              复制邀请 URL
            </button>
          </div>
        </div>
      </article>

      <article class="cp-card">
        <div v-if="loading" class="cp-form-stack" role="status">
          <div class="cp-skeleton-line" style="width: 65%" />
          <div class="cp-skeleton-line" style="width: 80%" />
        </div>
        <div class="cp-form-stack" v-else>
          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th>受邀邮箱</th>
                  <th>预设角色</th>
                  <th>状态</th>
                  <th>过期时间 (UTC)</th>
                  <th>创建时间 (UTC)</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="inv in invitations" :key="inv.id" :data-testid="`inv-row-${inv.id}`">
                  <td><strong>{{ inv.email }}</strong></td>
                  <td><span :class="ROLE_META[inv.role].badgeClass">{{ ROLE_META[inv.role].label }}</span></td>
                  <td><span :class="statusBadge(inv.status).cls">{{ statusBadge(inv.status).label }}</span></td>
                  <td>{{ formatUtcDateTime(inv.expires_at) }}</td>
                  <td>{{ formatUtcDateTime(inv.created_at) }}</td>
                  <td>
                    <DisabledActionHint
                      :id="`rev-inv-${inv.id}`"
                      :disabled="inv.status !== 'pending'"
                      reason="仅处于「待激活」状态的邀请允许撤销"
                    >
                      <template #default="{ describedBy }">
                        <button
                          type="button"
                          class="cp-btn cp-btn-sm cp-btn-danger"
                          :disabled="inv.status !== 'pending'"
                          :aria-describedby="describedBy"
                          :data-testid="`revoke-inv-btn-${inv.id}`"
                          @click="handleRevoke(inv)"
                        >
                          撤销邀请
                        </button>
                      </template>
                    </DisabledActionHint>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="cp-mobile-cards">
            <div v-for="inv in invitations" :key="`m:${inv.id}`" class="cp-mobile-card">
              <div class="cp-mobile-card-row">
                <strong>{{ inv.email }}</strong>
                <span :class="statusBadge(inv.status).cls">{{ statusBadge(inv.status).label }}</span>
              </div>
              <div class="cp-field-help">过期：{{ formatUtcDateTime(inv.expires_at) }}</div>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-danger"
                :disabled="inv.status !== 'pending'"
                @click="handleRevoke(inv)"
              >
                撤销邀请
              </button>
            </div>
          </div>
        </div>
      </article>
    </div>
  </section>
</template>
