<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, type ApiSchemas } from '@/api/client'
import { announceStatus, useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import DnsNavTabs from '../components/DnsNavTabs.vue'
import { integrationsApi } from '../api'
import '../integrations.css'
import {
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
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')

const binding = ref<ApiSchemas['DnsBinding'] | null>(null)
const diff = ref<ApiSchemas['DnsDiffResponse'] | null>(null)

const syncBusy = ref(false)
const resolveBusy = ref(false)
const resolveError = ref('')

const resolveForm = reactive({
  resolution: 'reconcile_from_cloud' as ApiSchemas['ResolveUnknownJobRequest']['resolution'],
  note: '',
})

async function loadDetail() {
  if (!bindingId.value) return
  loading.value = true
  localError.value = null
  try {
    const [b, d] = await Promise.all([
      integrationsApi.getDnsBinding(bindingId.value),
      integrationsApi.getDnsBindingDiff(bindingId.value),
    ])
    binding.value = b
    diff.value = d
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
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
    await loadDetail()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    resolveBusy.value = false
  }
}

onMounted(() => {
  void loadDetail()
})
</script>

<template>
  <section class="cp-int-page" data-testid="dns-binding-detail-view">
    <header class="cp-int-header">
      <div class="cp-int-title-group">
        <DataFreshnessBadge :updated-at="updatedAt" label="差异核验时间" />
        <h1>DNS 同步差异与冲突处置</h1>
        <p class="cp-int-subtitle">
          对比预期值与远端记录值、API 回读状态与 DNS 传播状态，支持手动重试同步及外部冲突裁决。
        </p>
      </div>
      <div class="cp-int-actions">
        <RouterLink to="/dns/bindings" class="cp-btn">← 返回绑定列表</RouterLink>
        <button type="button" class="cp-btn" :disabled="loading" @click="loadDetail">↻ 刷新差异</button>
        <DisabledActionHint
          id="detail-sync-hint"
          :disabled="!canWrite"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy, title, disabled }">
            <button
              type="button"
              class="cp-btn cp-btn-primary"
              data-testid="detail-sync-btn"
              :disabled="disabled || syncBusy || !binding"
              :aria-describedby="describedBy"
              :title="title"
              @click="handleRetrySync"
            >
              {{ syncBusy ? '同步中…' : '手动重试同步' }}
            </button>
          </template>
        </DisabledActionHint>
      </div>
    </header>

    <DnsNavTabs />

    <ErrorBanner :error="localError" allow-retry @dismiss="localError = null" @retry="loadDetail" />

    <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" aria-live="polite" data-testid="dns-detail-notice">
      {{ notice }}
    </div>

    <div v-if="loading" class="cp-card" aria-busy="true">
      <div class="cp-skeleton-line" style="width: 45%; margin-bottom: 10px" />
      <div class="cp-skeleton-line" style="width: 85%" />
    </div>

    <template v-else-if="binding && diff">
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

      <div class="cp-card">
        <h2 style="margin: 0 0 12px; font-size: 16px">{{ binding.fqdn }} · 绑定概览</h2>
        <div class="cp-grid-3">
          <div>
            <div class="cp-field-help">绑定版本 / 协议模式</div>
            <strong>v{{ binding.version }} · {{ RECORD_MODE_LABELS[binding.record_mode] }}</strong>
          </div>
          <div>
            <div class="cp-field-help">A / AAAA 独立状态</div>
            <div class="cp-chip-list" style="margin-top: 4px">
              <span :class="DNS_RECORD_STATUS_META[binding.a_status ?? 'none'].badgeClass">
                A: {{ DNS_RECORD_STATUS_META[binding.a_status ?? 'none'].label }}
              </span>
              <span :class="DNS_RECORD_STATUS_META[binding.aaaa_status ?? 'none'].badgeClass">
                AAAA: {{ DNS_RECORD_STATUS_META[binding.aaaa_status ?? 'none'].label }}
              </span>
            </div>
          </div>
          <div>
            <div class="cp-field-help">同步与传播状态</div>
            <div class="cp-chip-list" style="margin-top: 4px">
              <span :class="DNS_SYNC_STATUS_META[binding.status].badgeClass">
                {{ DNS_SYNC_STATUS_META[binding.status].icon }} {{ DNS_SYNC_STATUS_META[binding.status].label }}
              </span>
              <span :class="DNS_PROPAGATION_META[binding.propagation_status].badgeClass">
                {{ DNS_PROPAGATION_META[binding.propagation_status].label }}
              </span>
            </div>
            <div class="cp-field-help" style="margin-top: 4px">
              最近同步：{{ formatUtcDateTime(binding.last_synced_at) }}
            </div>
          </div>
        </div>
      </div>

      <div class="cp-card">
        <h2 style="margin: 0 0 12px; font-size: 16px">记录集差异对比 (Expected vs Remote)</h2>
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
                  <code>{{ rec.expected_values.length ? rec.expected_values.join(', ') : '(无)' }}</code>
                </td>
                <td>
                  <code>{{ rec.remote_values.length ? rec.remote_values.join(', ') : '(无)' }}</code>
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

        <div class="cp-mobile-cards" aria-label="记录集差异卡片">
          <article v-for="rec in diff.records" :key="`m-${rec.record_type}`" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ rec.record_type }}</strong>
              <span :class="rec.in_sync ? 'cp-badge cp-badge-success' : 'cp-badge cp-badge-danger'">
                {{ rec.in_sync ? '✓ 一致' : '✕ 存在差异' }}
              </span>
            </div>
            <div class="cp-mobile-card-row">
              <span>预期值</span>
              <code>{{ rec.expected_values.join(', ') || '(无)' }}</code>
            </div>
            <div class="cp-mobile-card-row">
              <span>远端值</span>
              <code>{{ rec.remote_values.join(', ') || '(无)' }}</code>
            </div>
          </article>
        </div>
      </div>

      <div class="cp-card" data-testid="dns-conflict-resolution-card">
        <h2 style="margin: 0 0 10px; font-size: 16px">冲突裁决与状态修正</h2>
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
