<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import ConfirmDangerModal from '@/shell/ConfirmDangerModal.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import { consoleApi } from '../api'
import ConsoleSubnav, { type ConsoleSubnavTab } from '../components/ConsoleSubnav.vue'
import '../console.css'
import {
  API_TOKEN_SCOPE_CATALOG,
  copyToClipboard,
  filterAllowedScopesForRole,
  formatDateTime,
  isScopeAllowedForRole,
  parseUtcDatetimeLocalInput,
  type ScopeTier,
} from '../helpers'

const auth = useAuthStore()
const currentRole = computed(() => auth.role.value)
const isSuperAdmin = computed(() => auth.isSuperAdmin.value)
const isReadonly = computed(() => auth.isReadonly.value)
const userTimezone = computed(() => auth.state.user?.timezone || 'Asia/Shanghai')

const settingsTabs = computed<ConsoleSubnavTab[]>(() => {
  const base: ConsoleSubnavTab[] = [
    { label: '个人资料与偏好', to: '/settings' },
    { label: '我的配额', to: '/settings/quotas' },
    { label: '多因素与会话', to: '/settings/security' },
    { label: 'API 令牌', to: '/settings/tokens' },
  ]
  if (isSuperAdmin.value) {
    base.push({ label: '加密备份与恢复', to: '/settings/backups' })
  }
  base.push({ label: '系统信息与健康', to: '/settings/system' })
  return base
})

const loading = ref(true)
const submitting = ref(false)
const rotatingId = ref<string | null>(null)
const revoking = ref(false)
const localError = ref<ApiError | null>(null)
const validationError = ref('')
const notice = ref('')

const tokens = ref<ApiSchemas['ApiTokenItem'][]>([])
const pagination = ref<ApiSchemas['PaginationMeta'] | null>(null)
const cursorStack = ref<string[]>([])
const currentCursor = ref<string | undefined>(undefined)

function defaultExpiryInput(days = 30): string {
  const d = new Date(Date.now() + days * 86400_000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`
}

const tokenName = ref('')
const selectedScopes = ref<string[]>(['read'])
const expiresAtInput = ref(defaultExpiryInput(30))
const rateLimitPerMin = ref(120)

// One-time plaintext reveal modal state (cleared on close, role change, and unmount)
const revealedToken = ref<ApiSchemas['CreateApiTokenResponse'] | null>(null)
const copiedSecret = ref(false)
const revealDialogRef = ref<HTMLElement | null>(null)
const revealCloseBtnRef = ref<HTMLButtonElement | null>(null)
const revealPreviousFocus = ref<HTMLElement | null>(null)

// Revoke confirm modal
const revokeTarget = ref<ApiSchemas['ApiTokenItem'] | null>(null)

function disabledReasonForTier(tier: ScopeTier): string {
  if (isReadonly.value && tier !== 'read') {
    return '只读角色（readonly）仅允许申请只读范围令牌'
  }
  if (!isSuperAdmin.value && tier === 'super_admin') {
    return '普通用户不可申请超级管理员范围（需 super_admin）'
  }
  return ''
}

function setExpiryPresetDays(days: number) {
  expiresAtInput.value = defaultExpiryInput(days)
}

function toggleScope(scope: string, tier: ScopeTier) {
  if (!isScopeAllowedForRole(tier, currentRole.value)) return
  if (selectedScopes.value.includes(scope)) {
    selectedScopes.value = selectedScopes.value.filter((s) => s !== scope)
  } else {
    selectedScopes.value = [...selectedScopes.value, scope]
  }
}

async function loadTokens(cursor?: string) {
  loading.value = true
  localError.value = null
  try {
    const res = await consoleApi.listApiTokens({
      limit: 50,
      cursor,
      sort_by: 'created_at',
      sort_dir: 'desc',
    })
    tokens.value = res.items
    pagination.value = res.pagination
    currentCursor.value = cursor
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

async function handleCreateToken() {
  validationError.value = ''
  notice.value = ''
  const name = tokenName.value.trim()
  if (!name) {
    validationError.value = '请输入令牌名称。'
    return
  }
  const allowedScopes = filterAllowedScopesForRole(selectedScopes.value, currentRole.value)
  if (allowedScopes.length === 0) {
    validationError.value = '请至少选择一个当前角色允许的权限范围 (scope)。'
    return
  }
  const expMs = parseUtcDatetimeLocalInput(expiresAtInput.value)
  if (!Number.isFinite(expMs) || expMs <= Date.now()) {
    validationError.value = '令牌过期时间必须晚于当前时间。'
    return
  }

  submitting.value = true
  localError.value = null
  try {
    const created = await consoleApi.createApiToken({
      name,
      scopes: allowedScopes,
      expires_at: new Date(expMs).toISOString(),
      rate_limit_per_min: Math.min(6000, Math.max(1, Number(rateLimitPerMin.value) || 120)),
    })
    revealedToken.value = created
    copiedSecret.value = false
    tokenName.value = ''
    selectedScopes.value = ['read']
    notice.value = `令牌「${created.token.name}」已创建，请立即保存明文密钥。`
    auth.announceStatus(notice.value, 'polite')
    await loadTokens(currentCursor.value)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    submitting.value = false
  }
}

async function handleRotateToken(item: ApiSchemas['ApiTokenItem']) {
  if (item.revoked) return
  rotatingId.value = item.id
  localError.value = null
  try {
    const rotated = await consoleApi.rotateApiToken(item.id)
    revealedToken.value = rotated
    copiedSecret.value = false
    notice.value = `令牌「${rotated.token.name}」已轮换，旧密钥已失效。`
    auth.announceStatus(notice.value, 'polite')
    await loadTokens(currentCursor.value)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    rotatingId.value = null
  }
}

async function confirmRevokeToken() {
  if (!revokeTarget.value) return
  revoking.value = true
  localError.value = null
  try {
    await consoleApi.revokeApiToken(revokeTarget.value.id)
    notice.value = `令牌「${revokeTarget.value.name}」已撤销。`
    revokeTarget.value = null
    auth.announceStatus(notice.value, 'polite')
    await loadTokens(currentCursor.value)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    revoking.value = false
  }
}

async function copySecret() {
  if (!revealedToken.value) return
  copiedSecret.value = await copyToClipboard(revealedToken.value.plaintext_secret)
}

function closeRevealModal() {
  revealedToken.value = null
  copiedSecret.value = false
}

function getRevealModalFocusables(): HTMLElement[] {
  if (!revealDialogRef.value) return []
  const selector = [
    'button:not(:disabled)',
    'a[href]',
    'input:not(:disabled)',
    'select:not(:disabled)',
    'textarea:not(:disabled)',
    '[tabindex]:not([tabindex="-1"])',
  ].join(', ')
  return Array.from(revealDialogRef.value.querySelectorAll<HTMLElement>(selector))
}

function handleRevealModalKeydown(event: KeyboardEvent) {
  if (!revealedToken.value) return
  if (event.key === 'Escape') {
    event.preventDefault()
    closeRevealModal()
    return
  }
  if (event.key === 'Tab') {
    const focusables = getRevealModalFocusables()
    if (focusables.length === 0) return
    const first = focusables[0]
    const last = focusables[focusables.length - 1]
    if (!first || !last) return
    const active = document.activeElement as HTMLElement | null
    if (event.shiftKey) {
      if (active === first || !revealDialogRef.value?.contains(active)) {
        event.preventDefault()
        last.focus()
      }
    } else if (active === last || !revealDialogRef.value?.contains(active)) {
      event.preventDefault()
      first.focus()
    }
  }
}

watch(revealedToken, async (val, prevVal) => {
  if (val && !prevVal) {
    revealPreviousFocus.value =
      typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null
    if (typeof window !== 'undefined') {
      window.addEventListener('keydown', handleRevealModalKeydown)
    }
    await nextTick()
    if (revealCloseBtnRef.value) {
      revealCloseBtnRef.value.focus()
    } else {
      getRevealModalFocusables()[0]?.focus()
    }
  } else if (!val && prevVal) {
    if (typeof window !== 'undefined') {
      window.removeEventListener('keydown', handleRevealModalKeydown)
    }
    revealPreviousFocus.value?.focus?.()
    revealPreviousFocus.value = null
  }
})

function nextPage() {
  if (!pagination.value?.next_cursor) return
  cursorStack.value.push(currentCursor.value ?? '')
  void loadTokens(pagination.value.next_cursor)
}

function prevPage() {
  if (cursorStack.value.length === 0) return
  const prev = cursorStack.value.pop()
  void loadTokens(prev || undefined)
}

watch(currentRole, (role) => {
  revealedToken.value = null
  copiedSecret.value = false
  const filtered = filterAllowedScopesForRole(selectedScopes.value, role)
  selectedScopes.value = filtered.length > 0 ? filtered : ['read']
})

onMounted(() => {
  void loadTokens()
})

onBeforeUnmount(() => {
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', handleRevealModalKeydown)
  }
  // Clear sensitive plaintext secret when leaving the route
  revealedToken.value = null
  copiedSecret.value = false
})
</script>

<template>
  <section class="cp-page" data-testid="api-tokens-page">
    <PageHeader
      title="API 令牌管理"
      :count="tokens.length"
      subtitle="创建最小权限范围、明确有效期与每分钟速率限制的 Bearer API 令牌；明文密钥仅在创建/轮换时展示一次"
    >
      <template #badge>
        <span class="cp-badge cp-badge-primary">
          {{ isReadonly ? '只读范围受限令牌' : isSuperAdmin ? '全范围令牌管理' : '个人授权上限令牌' }}
        </span>
      </template>
    </PageHeader>

    <ConsoleSubnav :tabs="settingsTabs" aria-label="系统与个人设置导航" />

    <ErrorBanner
      :error="localError"
      :allow-retry="true"
      @retry="loadTokens(currentCursor)"
      @dismiss="localError = null"
    />

    <div v-if="validationError" class="cp-notice-box cp-notice-danger" role="alert">
      {{ validationError }}
    </div>

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite">
      {{ notice }}
    </div>

    <section class="cp-card">
      <h2 style="margin: 0 0 12px; font-size: 18px">创建 API 令牌</h2>
      <div v-if="isReadonly" class="cp-notice-box cp-notice-warning" style="margin-bottom: 12px" data-testid="token-readonly-cap-notice">
        当前为只读角色（readonly），系统已将可申请权限范围限制为只读 scope；写入与管理员 scope 已被禁止。
      </div>
      <div v-else-if="!isSuperAdmin" class="cp-notice-box cp-notice-primary" style="margin-bottom: 12px" data-testid="token-member-cap-notice">
        普通用户的 API 令牌权限上限受个人角色及云账号授权（grants）约束，不可申请管理员 scope。
      </div>

      <form class="cp-form-stack" data-testid="create-token-form" @submit.prevent="handleCreateToken">
        <div class="cp-grid-3">
          <div class="cp-field-group">
            <label for="tok-name">令牌名称</label>
            <input
              id="tok-name"
              v-model="tokenName"
              type="text"
              class="cp-input"
              required
              maxlength="128"
              placeholder="例如 ci-readonly-monitor"
              data-testid="token-name-input"
            />
          </div>
          <div class="cp-field-group">
            <label for="tok-rate">速率限制 (次/分钟, 1-6000)</label>
            <input
              id="tok-rate"
              v-model.number="rateLimitPerMin"
              type="number"
              min="1"
              max="6000"
              class="cp-input"
              data-testid="token-rate-input"
            />
          </div>
          <div class="cp-field-group">
            <label for="tok-expiry">过期时间 (UTC)</label>
            <input
              id="tok-expiry"
              v-model="expiresAtInput"
              type="datetime-local"
              class="cp-input"
              required
              data-testid="token-expiry-input"
            />
            <div class="cp-row-actions">
              <button type="button" class="cp-btn cp-btn-sm" @click="setExpiryPresetDays(7)">7 天</button>
              <button type="button" class="cp-btn cp-btn-sm" @click="setExpiryPresetDays(30)">30 天</button>
              <button type="button" class="cp-btn cp-btn-sm" @click="setExpiryPresetDays(90)">90 天</button>
            </div>
          </div>
        </div>

        <fieldset style="border: 1px solid var(--cp-border); border-radius: var(--cp-radius-sm); padding: 14px">
          <legend style="font-size: 13px; font-weight: 600; padding: 0 6px">权限范围选择 (按角色上限裁剪)</legend>
          <div class="cp-scope-grid">
            <label
              v-for="item in API_TOKEN_SCOPE_CATALOG"
              :key="item.scope"
              class="cp-scope-item"
              :class="{ disabled: !isScopeAllowedForRole(item.tier, currentRole) }"
              :title="disabledReasonForTier(item.tier) || item.description"
            >
              <input
                type="checkbox"
                :checked="selectedScopes.includes(item.scope)"
                :disabled="!isScopeAllowedForRole(item.tier, currentRole)"
                :data-testid="`scope-checkbox-${item.scope}`"
                @change="toggleScope(item.scope, item.tier)"
              />
              <div>
                <strong>{{ item.label }}</strong>
                <div class="cp-field-help">{{ item.description }}</div>
                <DisabledActionHint
                  v-if="!isScopeAllowedForRole(item.tier, currentRole)"
                  :id="`scope-disabled-${item.scope}`"
                  :disabled="true"
                  :reason="disabledReasonForTier(item.tier)"
                />
              </div>
            </label>
          </div>
        </fieldset>

        <div class="cp-row-actions">
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="submitting" data-testid="create-token-submit">
            <CpIcon name="key" :size="16" />
            <span>{{ submitting ? '签发中…' : '签发 API 令牌' }}</span>
          </button>
        </div>
      </form>
    </section>

    <div v-if="loading && tokens.length === 0" class="cp-form-stack" aria-busy="true">
      <div v-for="n in 3" :key="n" class="cp-skeleton-row" />
    </div>

    <EmptyState
      v-else-if="tokens.length === 0"
      icon="key"
      title="暂无 API 令牌记录"
      description="在上方表单中选择权限范围和有效期即可签发新的 Bearer API 令牌。"
      data-testid="tokens-empty"
    />

    <div v-else class="cp-table-card">
      <div style="padding: 16px 20px 10px">
        <h2 style="margin: 0; font-size: 18px">已有 API 令牌（仅展示掩码前缀）</h2>
      </div>
      <div class="cp-table-wrap">
        <table class="cp-table">
          <thead>
            <tr>
              <th>名称与掩码前缀</th>
              <th>权限范围 (Scopes)</th>
              <th>速率限制</th>
              <th>有效期 / 最近使用</th>
              <th>状态</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="tok in tokens" :key="tok.id" :data-testid="`token-row-${tok.id}`">
              <td>
                <strong>{{ tok.name }}</strong>
                <div class="cp-field-help">前缀：<code class="cp-mono">{{ tok.prefix }}••••</code></div>
              </td>
              <td>
                <div class="cp-chip-list">
                  <span v-for="s in tok.scopes" :key="s" class="cp-badge">{{ s }}</span>
                </div>
              </td>
              <td class="cp-num">{{ tok.rate_limit_per_min }} req/min</td>
              <td>
                <div class="cp-num">到期：{{ formatDateTime(tok.expires_at, userTimezone) }}</div>
                <div class="cp-field-help cp-num">
                  最近使用：{{ tok.last_used_at ? formatDateTime(tok.last_used_at, userTimezone) : '尚未使用' }}
                </div>
              </td>
              <td>
                <span class="cp-badge" :class="tok.revoked ? 'cp-badge-danger' : 'cp-badge-success'">
                  {{ tok.revoked ? '已撤销' : '有效' }}
                </span>
              </td>
              <td>
                <div v-if="!tok.revoked" class="cp-row-actions">
                  <button
                    type="button"
                    class="cp-btn cp-btn-sm"
                    :disabled="rotatingId === tok.id"
                    :data-testid="`token-rotate-${tok.id}`"
                    @click="handleRotateToken(tok)"
                  >
                    {{ rotatingId === tok.id ? '轮换中…' : '轮换密钥' }}
                  </button>
                  <button
                    type="button"
                    class="cp-btn cp-btn-sm cp-btn-danger"
                    :data-testid="`token-revoke-${tok.id}`"
                    @click="revokeTarget = tok"
                  >
                    撤销
                  </button>
                </div>
                <span v-else class="cp-field-help">已不可用</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="cp-mobile-cards" style="padding: 12px">
        <article v-for="tok in tokens" :key="`m-${tok.id}`" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong>{{ tok.name }}</strong>
            <span class="cp-badge" :class="tok.revoked ? 'cp-badge-danger' : 'cp-badge-success'">
              {{ tok.revoked ? '已撤销' : '有效' }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <code class="cp-mono">{{ tok.prefix }}••••</code>
            <span class="cp-num">{{ tok.rate_limit_per_min }} req/min</span>
          </div>
          <div v-if="!tok.revoked" class="cp-row-actions">
            <button type="button" class="cp-btn cp-btn-sm" @click="handleRotateToken(tok)">轮换</button>
            <button type="button" class="cp-btn cp-btn-sm cp-btn-danger" @click="revokeTarget = tok">撤销</button>
          </div>
        </article>
      </div>

      <div class="cp-pagination" style="padding: 12px 16px">
        <span class="cp-field-help cp-num">本页 {{ tokens.length }} 枚令牌</span>
        <div class="cp-pagination-pages">
          <button type="button" class="cp-pagination-btn" :disabled="cursorStack.length === 0" @click="prevPage">
            上一页
          </button>
          <span class="cp-pagination-btn is-active" aria-current="page">{{ cursorStack.length + 1 }}</span>
          <button type="button" class="cp-pagination-btn" :disabled="!pagination?.has_more" @click="nextPage">
            下一页
          </button>
        </div>
      </div>
    </div>

    <!-- One-time plaintext secret reveal modal -->
    <div
      v-if="revealedToken"
      class="cp-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="token-reveal-title"
      data-testid="token-reveal-modal"
      @click.self="closeRevealModal"
    >
      <div ref="revealDialogRef" class="cp-modal-dialog cp-form-stack">
        <h2 id="token-reveal-title" style="margin: 0; font-size: 18px">
          请立即保存 API 令牌密钥（仅显示一次）
        </h2>
        <div class="cp-notice-box cp-notice-warning">
          服务器仅保存该密钥的不可逆哈希摘要。关闭此弹窗或离开本页后，您将无法再次查看完整明文密钥。
        </div>
        <div>
          <div class="cp-field-help">令牌名称：<strong>{{ revealedToken.token.name }}</strong></div>
          <pre class="cp-code-box" style="margin-top: 6px" data-testid="token-plaintext-secret">{{ revealedToken.plaintext_secret }}</pre>
        </div>
        <div class="cp-row-actions" style="justify-content: flex-end">
          <button type="button" class="cp-btn" data-testid="token-copy-secret-btn" @click="copySecret">
            <CpIcon name="copy" :size="15" />
            <span>{{ copiedSecret ? '已复制密钥' : '复制密钥' }}</span>
          </button>
          <button
            ref="revealCloseBtnRef"
            type="button"
            class="cp-btn cp-btn-primary"
            data-testid="token-reveal-close-btn"
            @click="closeRevealModal"
          >
            我已妥善保存，关闭
          </button>
        </div>
      </div>
    </div>

    <ConfirmDangerModal
      :open="Boolean(revokeTarget)"
      mode="destroy"
      title="撤销 API 令牌"
      :resource-name="revokeTarget?.name ?? ''"
      :require-confirm-text="false"
      :requires-reauth="false"
      impact-summary="撤销后使用该令牌的自动化脚本与客户端将立即收到 401 未认证错误，且操作不可逆。"
      :loading="revoking"
      @close="revokeTarget = null"
      @confirm="confirmRevokeToken"
    />
  </section>
</template>
