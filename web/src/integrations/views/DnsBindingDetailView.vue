<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { announceStatus, markDataFresh, useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import DnsNavTabs from '../components/DnsNavTabs.vue'
import { integrationsApi } from '../api'
import '../integrations.css'
import {
  copyToClipboard,
  DNS_PROPAGATION_META,
  DNS_RECORD_STATUS_META,
  DNS_SYNC_STATUS_META,
  formatUtcDateTime,
  RECORD_MODE_LABELS,
} from '../helpers'

const route = useRoute()
const auth = useAuthStore()
const canWrite = computed(() => !auth.isReadonly.value)
const bindingId = computed(() => String(route.params.id || ''))

const loading = ref(true)
const refreshing = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
let loadSeq = 0

const binding = ref<ApiSchemas['DnsBinding'] | null>(null)
const diff = ref<ApiSchemas['DnsDiffResponse'] | null>(null)

const syncBusy = ref(false)
const resolveBusy = ref(false)
const resolveError = ref('')
const copiedField = ref<string | null>(null)
let copyTimer: ReturnType<typeof setTimeout> | null = null

const resolveForm = reactive({
  resolution: 'reconcile_from_cloud' as ApiSchemas['ResolveUnknownJobRequest']['resolution'],
  note: '',
})

async function handleCopy(field: string, value: string) {
  const ok = await copyToClipboard(value)
  if (!ok) return
  copiedField.value = field
  if (copyTimer) clearTimeout(copyTimer)
  copyTimer = setTimeout(() => {
    copiedField.value = null
  }, 1500)
}

function clearStaleBindingState() {
  binding.value = null
  diff.value = null
  notice.value = ''
  localError.value = null
  resolveError.value = ''
  resolveForm.note = ''
  copiedField.value = null
}

async function loadDetail(isRefresh = false) {
  const targetId = bindingId.value
  if (!targetId) {
    loading.value = false
    return
  }
  const seq = ++loadSeq
  if (isRefresh && binding.value) {
    refreshing.value = true
  } else {
    loading.value = true
  }
  localError.value = null
  try {
    const [b, d] = await Promise.all([
      integrationsApi.getDnsBinding(targetId),
      integrationsApi.getDnsBindingDiff(targetId),
    ])
    if (seq !== loadSeq || targetId !== bindingId.value) return
    binding.value = b
    diff.value = d
    markDataFresh()
  } catch (err) {
    if (seq !== loadSeq || targetId !== bindingId.value) return
    if (err instanceof ApiError) localError.value = err
  } finally {
    if (seq === loadSeq) {
      loading.value = false
      refreshing.value = false
    }
  }
}

async function handleRetrySync() {
  if (!canWrite.value || !binding.value || syncBusy.value) return
  syncBusy.value = true
  localError.value = null
  try {
    const accepted = await integrationsApi.syncDnsBinding(binding.value.id)
    binding.value = { ...binding.value, status: 'syncing', sync_status: 'syncing' }
    notice.value = `已触发手动对账与同步重试（状态：${accepted.status}${accepted.job_id ? `，任务 ${accepted.job_id}` : ''}）。`
    announceStatus(notice.value, 'polite')
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    syncBusy.value = false
  }
}

async function handleResolveConflict() {
  if (!canWrite.value || !binding.value || resolveBusy.value) return
  resolveError.value = ''
  const note = resolveForm.note.trim()
  if (!note) {
    resolveError.value = '请填写冲突裁决原因与处理说明'
    return
  }

  resolveBusy.value = true
  localError.value = null
  try {
    const accepted = await integrationsApi.resolveDnsConflict(binding.value.id, {
      resolution: resolveForm.resolution,
      note,
    })
    notice.value = `已提交冲突裁决方案（${resolveForm.resolution}，状态：${accepted.status}）。`
    announceStatus(notice.value, 'polite')
    resolveForm.note = ''
    await loadDetail(true)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    resolveBusy.value = false
  }
}

watch(bindingId, (nextId, prevId) => {
  if (nextId !== prevId) {
    ++loadSeq
    clearStaleBindingState()
    void loadDetail(false)
  }
})

onMounted(() => {
  void loadDetail(false)
})

onBeforeUnmount(() => {
  if (copyTimer) clearTimeout(copyTimer)
})
</script>

<template>
  <section class="cp-page" data-testid="dns-binding-detail-view">
    <PageHeader
      title="DNS 同步差异与冲突处置"
      subtitle="对比预期地址与已读回远端记录值、API 回读状态及 DNS 传播核验，支持手动重试同步及外部冲突裁决。"
      back-to="/dns/bindings"
      back-label="DDNS 绑定列表"
      :breadcrumb="binding?.fqdn || bindingId"
      show-bell-link
    >
      <template #actions>
        <RouterLink to="/dns/bindings" class="cp-btn" data-testid="back-to-bindings-link">
          <CpIcon name="chevron-left" :size="16" />
          <span>返回绑定列表</span>
        </RouterLink>
        <button
          type="button"
          class="cp-btn"
          data-testid="refresh-diff-btn"
          :disabled="loading || refreshing"
          :aria-busy="refreshing"
          @click="loadDetail(true)"
        >
          <CpIcon name="refresh" :size="16" />
          <span>{{ refreshing ? '核验中…' : '刷新核验' }}</span>
        </button>
        <DisabledActionHint
          id="detail-sync-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, title, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-hero cp-btn-primary"
              data-testid="detail-sync-btn"
              :disabled="disabled || syncBusy || !binding"
              :aria-describedby="describedBy"
              :title="title"
              @click="handleRetrySync"
            >
              <CpIcon name="restart" :size="18" />
              <span>{{ syncBusy ? '同步中…' : '手动重试同步' }}</span>
            </button>
          </template>
        </DisabledActionHint>
      </template>

      <template #below>
        <DnsNavTabs />
      </template>
    </PageHeader>

    <ErrorBanner :error="localError" allow-retry @dismiss="localError = null" @retry="loadDetail(true)" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="dns-detail-notice">
      {{ notice }}
    </div>

    <div v-if="loading" class="cp-form-stack" aria-busy="true" data-testid="dns-detail-loading">
      <div class="cp-skeleton-card">
        <div class="cp-skeleton-line" style="width: 45%" />
        <div class="cp-skeleton-line" style="width: 80%" />
      </div>
      <div class="cp-skeleton-card">
        <div class="cp-skeleton-row" />
        <div class="cp-skeleton-row" />
      </div>
    </div>

    <EmptyState
      v-else-if="!binding || !diff"
      icon="dns"
      title="未找到该 DDNS 绑定记录"
      description="绑定可能已被移除，或当前账号无权查看该记录。"
    >
      <template #actions>
        <RouterLink to="/dns/bindings" class="cp-btn cp-btn-primary">
          返回绑定列表
        </RouterLink>
      </template>
    </EmptyState>

    <template v-else>
      <div
        v-if="diff.has_conflict"
        class="cp-notice-box cp-notice-danger"
        role="alert"
        aria-live="assertive"
        data-testid="dns-detail-conflict-alert"
      >
        <strong>⚠ 外部修改 / 冲突告警：</strong>
        <span>{{ diff.conflict_reason || '检测到远端记录与预期版本不一致，系统已暂停自动覆盖，请人工裁决。' }}</span>
      </div>

      <!-- Object Identity & Copyable Long FQDN Card -->
      <div class="cp-card" data-testid="dns-binding-identity-card">
        <div class="cp-int-identity-header">
          <div class="cp-int-identity-main">
            <span class="cp-int-identity-label">受管记录 FQDN（可断行复制）</span>
            <div class="cp-int-fqdn-hero">
              <code class="cp-int-breakable-fqdn" data-testid="detail-fqdn-text">{{ binding.fqdn }}</code>
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :aria-label="`复制记录名称 ${binding.fqdn}`"
                data-testid="copy-detail-fqdn-btn"
                @click="handleCopy('fqdn', binding.fqdn)"
              >
                <CpIcon :name="copiedField === 'fqdn' ? 'check' : 'copy'" :size="15" />
                <span>{{ copiedField === 'fqdn' ? '已复制' : '复制 FQDN' }}</span>
              </button>
            </div>
          </div>

          <div class="cp-chip-list">
            <span :class="DNS_SYNC_STATUS_META[binding.status].badgeClass" data-testid="detail-sync-badge">
              {{ DNS_SYNC_STATUS_META[binding.status].icon }} {{ DNS_SYNC_STATUS_META[binding.status].label }}
            </span>
            <span :class="DNS_PROPAGATION_META[binding.propagation_status].badgeClass">
              {{ DNS_PROPAGATION_META[binding.propagation_status].label }}
            </span>
          </div>
        </div>

        <dl class="cp-grid-4 cp-int-identity-grid">
          <div class="cp-int-id-cell">
            <dt>绑定版本 / 协议</dt>
            <dd class="cp-num">v{{ binding.version }} · {{ RECORD_MODE_LABELS[binding.record_mode] }}</dd>
          </div>
          <div class="cp-int-id-cell">
            <dt>目标实例 ID</dt>
            <dd class="cp-int-copy-inline">
              <code class="cp-int-breakable">{{ binding.instance_id }}</code>
              <button
                type="button"
                class="cp-int-mini-copy"
                :aria-label="`复制实例 ID ${binding.instance_id}`"
                @click="handleCopy('instance', binding.instance_id)"
              >
                <CpIcon :name="copiedField === 'instance' ? 'check' : 'copy'" :size="13" />
              </button>
            </dd>
          </div>
          <div class="cp-int-id-cell">
            <dt>A / AAAA 独立状态</dt>
            <dd class="cp-chip-list">
              <span :class="DNS_RECORD_STATUS_META[binding.a_status ?? 'none'].badgeClass">
                A: {{ DNS_RECORD_STATUS_META[binding.a_status ?? 'none'].label }}
              </span>
              <span :class="DNS_RECORD_STATUS_META[binding.aaaa_status ?? 'none'].badgeClass">
                AAAA: {{ DNS_RECORD_STATUS_META[binding.aaaa_status ?? 'none'].label }}
              </span>
            </dd>
          </div>
          <div class="cp-int-id-cell">
            <dt>最近核验同步时间</dt>
            <dd class="cp-num">{{ formatUtcDateTime(binding.last_synced_at) }}</dd>
          </div>
        </dl>
      </div>

      <!-- Side-by-side Expected vs Readback IP Cards -->
      <div class="cp-card" data-testid="dns-side-by-side-diff">
        <div class="cp-section-header" style="margin-bottom: 14px">
          <h2 class="cp-card-title" style="font-size: 18px; line-height: 26px">
            期望地址 vs 已读回地址（并列对比）
          </h2>
          <span class="cp-field-help">TTL {{ binding.ttl }}s</span>
        </div>

        <div class="cp-grid-2">
          <article
            v-for="rec in diff.records"
            :key="`card-${rec.record_type}`"
            class="cp-int-diff-card"
            :class="{ 'is-conflict': !rec.in_sync }"
            :data-testid="`diff-compare-card-${rec.record_type}`"
          >
            <div class="cp-int-diff-card-head">
              <strong>{{ rec.record_type }} 记录</strong>
              <div class="cp-chip-list">
                <span :class="rec.in_sync ? 'cp-badge cp-badge-success' : 'cp-badge cp-badge-danger'">
                  {{ rec.in_sync ? '✓ 一致' : '✕ 存在差异' }}
                </span>
                <span :class="rec.api_readback_ok ? 'cp-badge cp-badge-success' : 'cp-badge cp-badge-warning'">
                  {{ rec.api_readback_ok ? '✓ API 已回读' : '⚠ 未确认回读' }}
                </span>
                <span :class="rec.dns_propagated ? 'cp-badge cp-badge-success' : 'cp-badge cp-badge-warning'">
                  {{ rec.dns_propagated ? '✓ DNS 已传播' : '⏳ 缓存等待中' }}
                </span>
              </div>
            </div>

            <div class="cp-int-ip-compare">
              <div class="cp-int-ip-pane">
                <div class="cp-int-ip-pane-label">期望地址 (Expected)</div>
                <div class="cp-int-ip-pane-val">
                  <code class="cp-int-breakable cp-num">
                    {{ rec.expected_values.length ? rec.expected_values.join(', ') : '(无)' }}
                  </code>
                </div>
              </div>
              <div class="cp-int-ip-pane" :class="{ 'is-mismatch': !rec.in_sync }">
                <div class="cp-int-ip-pane-label">远端已读回地址 (Remote Readback)</div>
                <div class="cp-int-ip-pane-val">
                  <code class="cp-int-breakable cp-num">
                    {{ rec.remote_values.length ? rec.remote_values.join(', ') : '(无)' }}
                  </code>
                </div>
              </div>
            </div>
          </article>
        </div>
      </div>

      <!-- Structured Diff Table + Mobile Cards -->
      <div class="cp-table-card">
        <div class="cp-table-wrap">
          <table class="cp-table" aria-label="记录集差异对比表">
            <thead>
              <tr>
                <th>记录类型</th>
                <th>预期值 (Expected)</th>
                <th>远端值 (Remote)</th>
                <th>一致状态</th>
                <th>API 回读</th>
                <th>DNS 传播</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="rec in diff.records"
                :key="rec.record_type"
                :data-testid="`diff-record-row-${rec.record_type}`"
              >
                <td><strong>{{ rec.record_type }}</strong></td>
                <td>
                  <code class="cp-int-breakable cp-num">{{ rec.expected_values.length ? rec.expected_values.join(', ') : '(无)' }}</code>
                </td>
                <td>
                  <code class="cp-int-breakable cp-num">{{ rec.remote_values.length ? rec.remote_values.join(', ') : '(无)' }}</code>
                </td>
                <td>
                  <span :class="rec.in_sync ? 'cp-badge cp-badge-success' : 'cp-badge cp-badge-danger'">
                    {{ rec.in_sync ? '✓ 一致' : '✕ 存在差异' }}
                  </span>
                </td>
                <td>
                  <span :class="rec.api_readback_ok ? 'cp-badge cp-badge-success' : 'cp-badge cp-badge-warning'">
                    {{ rec.api_readback_ok ? '✓ 已回读' : '⚠ 未确认' }}
                  </span>
                </td>
                <td>
                  <span :class="rec.dns_propagated ? 'cp-badge cp-badge-success' : 'cp-badge cp-badge-warning'">
                    {{ rec.dns_propagated ? '✓ 已传播' : '⏳ 缓存等待中' }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="cp-mobile-cards" aria-label="记录集差异卡片">
        <article v-for="rec in diff.records" :key="`m-${rec.record_type}`" class="cp-mobile-card">
          <div class="cp-mobile-card-row">
            <strong>{{ rec.record_type }}</strong>
            <span :class="rec.in_sync ? 'cp-badge cp-badge-success' : 'cp-badge cp-badge-danger'">
              {{ rec.in_sync ? '✓ 一致' : '✕ 存在差异' }}
            </span>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">预期值</span>
            <code class="cp-int-breakable cp-num">{{ rec.expected_values.join(', ') || '(无)' }}</code>
          </div>
          <div class="cp-mobile-card-row">
            <span class="cp-text-muted">远端值</span>
            <code class="cp-int-breakable cp-num">{{ rec.remote_values.join(', ') || '(无)' }}</code>
          </div>
        </article>
      </div>

      <!-- Conflict Resolution Form -->
      <div class="cp-card" data-testid="dns-conflict-resolution-card">
        <h2 style="margin: 0 0 10px; font-size: 18px">冲突裁决与状态修正</h2>
        <form class="cp-form-stack" @submit.prevent="handleResolveConflict">
          <div class="cp-grid-2">
            <div class="cp-field-group">
              <label for="conflict-resolution-select">裁决动作</label>
              <select
                id="conflict-resolution-select"
                v-model="resolveForm.resolution"
                class="cp-select"
                :disabled="!canWrite"
                data-testid="conflict-resolution-select"
              >
                <option value="reconcile_from_cloud">从远端状态对账并收敛 (reconcile_from_cloud)</option>
                <option value="mark_succeeded">确认覆写并标记为已同步 (mark_succeeded)</option>
                <option value="mark_failed">标记为失败并保留人工排查 (mark_failed)</option>
              </select>
            </div>
            <div class="cp-field-group">
              <label for="conflict-note-input">裁决说明（必填，记入审计日志）</label>
              <input
                id="conflict-note-input"
                v-model="resolveForm.note"
                class="cp-input"
                :disabled="!canWrite"
                placeholder="例如：确认远端记录为旧主机遗留，执行覆写"
                data-testid="conflict-note-input"
              />
            </div>
          </div>

          <p v-if="resolveError" class="cp-field-error" role="alert">{{ resolveError }}</p>

          <div class="cp-row-actions">
            <DisabledActionHint
              id="resolve-conflict-hint"
              :disabled="!canWrite"
              reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
            >
              <template #default="{ describedBy, title, disabled }">
                <button
                  type="submit"
                  class="cp-btn cp-btn-warning"
                  data-testid="resolve-conflict-submit-btn"
                  :disabled="disabled || resolveBusy"
                  :aria-describedby="describedBy"
                  :title="title"
                >
                  {{ resolveBusy ? '提交裁决中…' : '提交冲突裁决' }}
                </button>
              </template>
            </DisabledActionHint>
          </div>
        </form>
      </div>
    </template>
  </section>
</template>

<style scoped>
.cp-int-identity-header {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  padding-bottom: 16px;
  border-bottom: 1px solid var(--cp-border);
  margin-bottom: 16px;
}

.cp-int-identity-main {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
  flex: 1 1 320px;
}

.cp-int-identity-label {
  font-size: 13px;
  color: var(--cp-text-muted);
  font-weight: 600;
}

.cp-int-fqdn-hero {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.cp-int-breakable-fqdn {
  font-size: 18px;
  line-height: 26px;
  font-weight: 700;
  color: var(--cp-text);
  overflow-wrap: anywhere;
  word-break: break-all;
}

.cp-int-breakable {
  overflow-wrap: anywhere;
  word-break: break-all;
}

.cp-int-identity-grid {
  margin: 0;
}

.cp-int-id-cell {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.cp-int-id-cell dt {
  font-size: 13px;
  color: var(--cp-text-muted);
}

.cp-int-id-cell dd {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  color: var(--cp-text);
}

.cp-int-copy-inline {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.cp-int-mini-copy {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  border-radius: 6px;
  border: 1px solid var(--cp-border);
  background: var(--cp-surface-muted);
  color: var(--cp-text-muted);
  cursor: pointer;
}

.cp-int-mini-copy:hover {
  color: var(--cp-primary);
  border-color: var(--cp-primary-border);
}

.cp-int-diff-card {
  border: 1px solid var(--cp-border);
  border-radius: var(--cp-radius-compact);
  padding: 16px;
  background: var(--cp-surface-muted);
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.cp-int-diff-card.is-conflict {
  border-color: rgba(180, 35, 46, 0.35);
  background: #FFF9FA;
}

.cp-int-diff-card-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.cp-int-ip-compare {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

.cp-int-ip-pane {
  background: var(--cp-surface);
  border: 1px solid var(--cp-border);
  border-radius: var(--cp-radius-sm);
  padding: 10px 12px;
}

.cp-int-ip-pane.is-mismatch {
  border-color: rgba(180, 35, 46, 0.45);
  background: var(--cp-danger-bg);
}

.cp-int-ip-pane-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--cp-text-muted);
  margin-bottom: 4px;
}

.cp-int-ip-pane-val {
  font-size: 14px;
  font-weight: 600;
  color: var(--cp-text);
}

@media (max-width: 767px) {
  .cp-int-ip-compare {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
