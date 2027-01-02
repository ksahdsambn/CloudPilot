<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import { useAuthStore } from '@/shell/authStore'
import EmptyState from '@/shell/EmptyState.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
import AccessModal from '../components/AccessModal.vue'
import { accessApi } from '../api'
import '../access.css'
import { COMMON_LIGHTSAIL_REGIONS, formatUtcDateTime, ROLE_META } from '../helpers'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)

const loading = ref(true)
const localError = ref<ApiError | null>(null)
const conflictNotice = ref('')
const notice = ref('')
const claimedInstanceId = ref<string | null>(null)

const resources = ref<ApiSchemas['UnassignedResource'][]>([])
const accounts = ref<ApiSchemas['CloudAccount'][]>([])
const users = ref<ApiSchemas['UserProfile'][]>([])

const filterAccountId = ref('')
const filterRegion = ref('')
const selectedIds = ref<string[]>([])

// Claim modal
const claimOpen = ref(false)
const claimingBusy = ref(false)
const targetResource = ref<ApiSchemas['UnassignedResource'] | null>(null)
const claimForm = reactive({
  owner_user_id: '',
  alias: '',
  protection_locked: true,
  traffic_rule_id: '',
})

const filteredResources = computed(() =>
  resources.value.filter((r) => {
    if (filterAccountId.value && r.account_id !== filterAccountId.value) return false
    if (filterRegion.value && r.region !== filterRegion.value) return false
    return true
  }),
)

const allVisibleSelected = computed(
  () =>
    filteredResources.value.length > 0 &&
    filteredResources.value.every((r) => selectedIds.value.includes(r.id)),
)

const selectedOwner = computed(
  () => users.value.find((u) => u.id === claimForm.owner_user_id) || null,
)

function toggleSelectAllVisible() {
  if (allVisibleSelected.value) {
    const visibleSet = new Set(filteredResources.value.map((r) => r.id))
    selectedIds.value = selectedIds.value.filter((id) => !visibleSet.has(id))
  } else {
    const merged = new Set(selectedIds.value)
    for (const r of filteredResources.value) merged.add(r.id)
    selectedIds.value = Array.from(merged)
  }
}

function toggleSelectOne(id: string) {
  const idx = selectedIds.value.indexOf(id)
  if (idx >= 0) selectedIds.value.splice(idx, 1)
  else selectedIds.value.push(id)
}

async function loadAll() {
  if (!isAdmin.value) {
    loading.value = false
    return
  }
  loading.value = true
  localError.value = null
  try {
    const [resList, accList, userList] = await Promise.all([
      accessApi.listUnassignedResources({ limit: 100 }),
      accessApi.listAccounts({ limit: 100 }),
      accessApi.listUsers({ limit: 100 }),
    ])
    resources.value = resList.items
    accounts.value = accList.items
    users.value = userList.items.filter((u) => !u.disabled)
    const validIds = new Set(resList.items.map((r) => r.id))
    selectedIds.value = selectedIds.value.filter((id) => validIds.has(id))
    auth.markDataFresh()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

function openClaimModal(res: ApiSchemas['UnassignedResource']) {
  targetResource.value = res
  conflictNotice.value = ''
  claimForm.owner_user_id = users.value[0]?.id || ''
  claimForm.alias = res.cloud_name
  claimForm.protection_locked = true
  claimForm.traffic_rule_id = ''
  claimOpen.value = true
}

async function handleClaim() {
  if (!targetResource.value || !claimForm.owner_user_id) return
  claimingBusy.value = true
  localError.value = null
  conflictNotice.value = ''
  notice.value = ''
  claimedInstanceId.value = null
  const target = targetResource.value
  try {
    const claimed = await accessApi.claimUnassignedResource(target.id, {
      owner_user_id: claimForm.owner_user_id,
      alias: claimForm.alias.trim() || null,
      protection_locked: claimForm.protection_locked,
      traffic_rule_id: claimForm.traffic_rule_id.trim() || null,
    })
    resources.value = resources.value.filter((r) => r.id !== target.id)
    selectedIds.value = selectedIds.value.filter((id) => id !== target.id)
    claimedInstanceId.value = claimed.id
    notice.value = `已将「${target.cloud_name}」认领归属至用户 ${selectedOwner.value?.username || claimForm.owner_user_id}（销毁保护锁：${claimForm.protection_locked ? '已开启' : '未开启'}）。`
    claimOpen.value = false
  } catch (err) {
    if (err instanceof ApiError) {
      localError.value = err
      if (err.status === 409 || err.code === 'RESOURCE_CONFLICT' || err.code === 'ALREADY_CLAIMED') {
        conflictNotice.value = `资源「${target.cloud_name}」已被其他管理员并发认领或状态已变更，已自动刷新最新未分配清单。`
        claimOpen.value = false
        await loadAll()
      }
    }
  } finally {
    claimingBusy.value = false
  }
}

onMounted(() => {
  void loadAll()
})
</script>

<template>
  <section class="cp-page" aria-label="未分配资源认领">
    <PageHeader
      title="未分配资源认领"
      :count="filteredResources.length"
      back-to="/accounts"
      back-label="云账号"
      breadcrumb="未分配资源认领"
      subtitle="认领扫描发现的存量 AWS Lightsail 实例、静态 IP、磁盘与快照，并列确认目标与归属人。"
      :show-search-link="true"
      :show-bell-link="true"
    >
      <template #actions>
        <button type="button" class="cp-btn cp-btn-sm" @click="loadAll">
          <CpIcon name="refresh" :size="16" />
          <span>刷新</span>
        </button>
      </template>
    </PageHeader>

    <div v-if="!isAdmin" class="cp-notice-box cp-notice-danger" role="alert">
      仅超级管理员可查看并认领未分配云端资源。
    </div>

    <div v-else class="cp-form-stack">
      <ErrorBanner :error="localError" @dismiss="localError = null" />

      <div v-if="conflictNotice" class="cp-notice-box cp-notice-warning" role="alert" data-testid="claim-conflict-notice">
        {{ conflictNotice }}
      </div>

      <div v-if="notice" class="cp-notice-box cp-notice-success" role="status" data-testid="claim-success-notice">
        <span>{{ notice }}</span>
        <router-link
          v-if="claimedInstanceId"
          :to="`/instances/${claimedInstanceId}`"
          style="margin-left: 10px; font-weight: 600;"
        >
          查看实例详情 →
        </router-link>
      </div>

      <div class="cp-card cp-grid-2">
        <div class="cp-field-group">
          <label for="ur-account">按云账号筛选</label>
          <select id="ur-account" v-model="filterAccountId" class="cp-select">
            <option value="">全部云账号</option>
            <option v-for="a in accounts" :key="a.id" :value="a.id">{{ a.alias }}</option>
          </select>
        </div>
        <div class="cp-field-group">
          <label for="ur-region">按区域筛选</label>
          <select id="ur-region" v-model="filterRegion" class="cp-select">
            <option value="">全部区域</option>
            <option v-for="r in COMMON_LIGHTSAIL_REGIONS" :key="r.id" :value="r.id">{{ r.id }}</option>
          </select>
        </div>
      </div>

      <div v-if="loading" class="cp-skeleton-card" role="status" aria-label="正在加载未分配资源">
        <div class="cp-skeleton-row" />
        <div class="cp-skeleton-row" />
      </div>

      <EmptyState
        v-else-if="filteredResources.length === 0"
        icon="accounts"
        title="暂无待认领资源"
        description="当前所有已扫描的云端资源均已完成归属分配。"
        data-testid="unassigned-empty"
      />

      <div v-else class="cp-form-stack">
        <div class="cp-table-card">
          <div class="cp-table-wrap">
            <table class="cp-table">
              <thead>
                <tr>
                  <th style="width: 44px;">
                    <input
                      type="checkbox"
                      aria-label="全选本页未分配资源"
                      :checked="allVisibleSelected"
                      @change="toggleSelectAllVisible"
                    />
                  </th>
                  <th>云端名称 / ARN</th>
                  <th>类型 / 规格</th>
                  <th>所属账号与区域</th>
                  <th>网络 / 状态</th>
                  <th>发现时间 (UTC)</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="res in filteredResources"
                  :key="res.id"
                  :class="{ 'is-selected': selectedIds.includes(res.id) }"
                  :data-testid="`unassigned-row-${res.id}`"
                >
                  <td>
                    <input
                      type="checkbox"
                      :aria-label="`选择 ${res.cloud_name}`"
                      :checked="selectedIds.includes(res.id)"
                      @change="toggleSelectOne(res.id)"
                    />
                  </td>
                  <td>
                    <strong>{{ res.cloud_name }}</strong>
                    <div class="cp-field-help"><code class="cp-mono">{{ res.cloud_arn }}</code></div>
                  </td>
                  <td>
                    <span class="cp-badge">{{ res.resource_type }}</span>
                    <div v-if="res.bundle_id" class="cp-field-help">{{ res.bundle_id }}</div>
                  </td>
                  <td>
                    <div>{{ res.account_alias || res.account_id }}</div>
                    <div class="cp-field-help"><code class="cp-mono">{{ res.region }}</code></div>
                  </td>
                  <td>
                    <div class="cp-num">{{ res.ipv4 || '无 IPv4' }}</div>
                    <div class="cp-field-help">{{ res.state }}</div>
                  </td>
                  <td class="cp-num">{{ formatUtcDateTime(res.discovered_at) }}</td>
                  <td>
                    <button
                      type="button"
                      class="cp-btn cp-btn-sm cp-btn-primary"
                      :data-testid="`claim-btn-${res.id}`"
                      @click="openClaimModal(res)"
                    >
                      认领并分配归属
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="cp-mobile-cards">
          <div v-for="res in filteredResources" :key="`m:${res.id}`" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ res.cloud_name }}</strong>
              <span class="cp-badge">{{ res.resource_type }}</span>
            </div>
            <div class="cp-field-help">
              {{ res.account_alias || res.account_id }} · {{ res.region }} · {{ res.ipv4 || '无 IPv4' }}
            </div>
            <button
              type="button"
              class="cp-btn cp-btn-sm cp-btn-primary"
              @click="openClaimModal(res)"
            >
              认领并分配归属
            </button>
          </div>
        </div>
      </div>
    </div>

    <AccessModal :open="claimOpen" title="认领未分配云端资源" :wide="true" @close="claimOpen = false">
      <form
        v-if="targetResource"
        class="cp-form-stack"
        data-testid="claim-resource-form"
        @submit.prevent="handleClaim"
      >
        <!-- Side-by-side target resource and owner preview -->
        <div class="cp-grid-2" data-testid="claim-side-by-side-preview">
          <div class="cp-notice-box">
            <div class="cp-field-help">认领目标资源</div>
            <strong style="display: block; margin-top: 4px;">{{ targetResource.cloud_name }}</strong>
            <div class="cp-field-help">
              {{ targetResource.account_alias || targetResource.account_id }} · {{ targetResource.region }}
            </div>
            <div class="cp-field-help" style="margin-top: 4px;">
              <code class="cp-mono">{{ targetResource.cloud_arn }}</code>
            </div>
          </div>

          <div class="cp-notice-box cp-notice-primary">
            <div class="cp-field-help">拟分配归属人</div>
            <strong style="display: block; margin-top: 4px;">
              {{ selectedOwner ? `${selectedOwner.display_name || selectedOwner.username}` : '尚未选择归属人' }}
            </strong>
            <div v-if="selectedOwner" class="cp-field-help">
              {{ selectedOwner.username }} · {{ ROLE_META[selectedOwner.role].label }}
            </div>
            <div class="cp-field-help" style="margin-top: 4px;">
              保护锁：{{ claimForm.protection_locked ? '开启（推荐）' : '关闭' }}
            </div>
          </div>
        </div>

        <div class="cp-field-group">
          <label for="cl-owner">指定归属用户 *</label>
          <select
            id="cl-owner"
            v-model="claimForm.owner_user_id"
            class="cp-select"
            required
            data-testid="claim-owner-select"
          >
            <option value="">请选择归属用户…</option>
            <option v-for="u in users" :key="u.id" :value="u.id">
              {{ u.username }} ({{ ROLE_META[u.role].label }})
            </option>
          </select>
        </div>

        <div class="cp-grid-2">
          <div class="cp-field-group">
            <label for="cl-alias">面板显示别名</label>
            <input id="cl-alias" v-model="claimForm.alias" type="text" class="cp-input" />
          </div>
          <div class="cp-field-group">
            <label for="cl-traffic-rule">关联流量策略 ID（可选）</label>
            <input
              id="cl-traffic-rule"
              v-model="claimForm.traffic_rule_id"
              type="text"
              class="cp-input"
              placeholder="留空则使用默认监控策略"
            />
          </div>
        </div>

        <label class="cp-check-label">
          <input
            v-model="claimForm.protection_locked"
            type="checkbox"
            data-testid="claim-protection-checkbox"
          />
          <span>默认开启销毁保护锁（<code>protection_locked = true</code>，推荐保持开启以防误删）</span>
        </label>

        <div v-if="!claimForm.protection_locked" class="cp-notice-box cp-notice-warning">
          ⚠ 已取消默认销毁保护锁，请确认目标用户具备对应销毁授权后再提交。
        </div>

        <div class="cp-access-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="claimOpen = false">取消</button>
          <button
            type="submit"
            class="cp-btn cp-btn-primary"
            :disabled="claimingBusy || !claimForm.owner_user_id"
            data-testid="claim-submit-btn"
          >
            {{ claimingBusy ? '认领中…' : '确认认领资源' }}
          </button>
        </div>
      </form>
    </AccessModal>
  </section>
</template>
