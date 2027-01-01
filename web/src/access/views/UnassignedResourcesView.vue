<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import AccessModal from '../components/AccessModal.vue'
import { accessApi } from '../api'
import '../access.css'
import { COMMON_LIGHTSAIL_REGIONS, formatUtcDateTime, ROLE_META } from '../helpers'

const auth = useAuthStore()
const isAdmin = computed(() => auth.isSuperAdmin.value)

const loading = ref(true)
const updatedAt = ref<string | null>(null)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const claimedInstanceId = ref<string | null>(null)

const resources = ref<ApiSchemas['UnassignedResource'][]>([])
const accounts = ref<ApiSchemas['CloudAccount'][]>([])
const users = ref<ApiSchemas['UserProfile'][]>([])

const filterAccountId = ref('')
const filterRegion = ref('')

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
    updatedAt.value = new Date().toISOString()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

function openClaimModal(res: ApiSchemas['UnassignedResource']) {
  targetResource.value = res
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
  try {
    const claimed = await accessApi.claimUnassignedResource(targetResource.value.id, {
      owner_user_id: claimForm.owner_user_id,
      alias: claimForm.alias.trim() || null,
      protection_locked: claimForm.protection_locked,
      traffic_rule_id: claimForm.traffic_rule_id.trim() || null,
    })
    resources.value = resources.value.filter((r) => r.id !== targetResource.value?.id)
    claimedInstanceId.value = claimed.id
    notice.value = `已将「${targetResource.value.cloud_name}」认领归属至用户 ${claimForm.owner_user_id}（销毁保护锁：${claimForm.protection_locked ? '已开启' : '未开启'}）。`
    claimOpen.value = false
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    claimingBusy.value = false
  }
}

onMounted(() => {
  void loadAll()
})
</script>

<template>
  <section class="cp-access-page" aria-label="未分配资源认领">
    <header class="cp-access-header">
      <div class="cp-access-title-group">
        <span class="cp-badge cp-badge-primary">云端发现与认领 · AWS-02 / VM-03</span>
        <h1>未分配资源认领</h1>
        <p class="cp-access-subtitle">
          认领扫描发现的存量 AWS Lightsail 实例/静态 IP/磁盘/快照，指定归属人并默认启用销毁保护锁。
        </p>
      </div>
      <div class="cp-access-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="扫描发现" />
        <button type="button" class="cp-btn cp-btn-sm" @click="loadAll">刷新</button>
        <router-link to="/accounts" class="cp-btn cp-btn-sm">返回云账号</router-link>
      </div>
    </header>

    <div v-if="!isAdmin" class="cp-notice-box cp-notice-danger" role="alert">
      仅超级管理员可查看并认领未分配云端资源。
    </div>

    <div class="cp-form-stack" v-else>
      <ErrorBanner :error="localError" @dismiss="localError = null" />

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

      <div v-if="loading" class="cp-card cp-form-stack" role="status">
        <div class="cp-skeleton-line" style="width: 65%" />
        <div class="cp-skeleton-line" style="width: 85%" />
      </div>

      <div v-else-if="filteredResources.length === 0" class="cp-card" data-testid="unassigned-empty">
        当前没有待认领的未分配云端资源。
      </div>

      <div class="cp-form-stack" v-else>
        <div class="cp-card cp-table-wrap">
          <table class="cp-table">
            <thead>
              <tr>
                <th>云端名称 / ARN</th>
                <th>类型 / 规格</th>
                <th>所属账号与区域</th>
                <th>网络 / 状态</th>
                <th>发现时间 (UTC)</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="res in filteredResources" :key="res.id" :data-testid="`unassigned-row-${res.id}`">
                <td>
                  <strong>{{ res.cloud_name }}</strong>
                  <div class="cp-field-help"><code>{{ res.cloud_arn }}</code></div>
                </td>
                <td>
                  <span class="cp-badge">{{ res.resource_type }}</span>
                  <div v-if="res.bundle_id" class="cp-field-help">{{ res.bundle_id }}</div>
                </td>
                <td>
                  <div>{{ res.account_alias || res.account_id }}</div>
                  <div class="cp-field-help"><code>{{ res.region }}</code></div>
                </td>
                <td>
                  <div>{{ res.ipv4 || '无 IPv4' }}</div>
                  <div class="cp-field-help">{{ res.state }}</div>
                </td>
                <td>{{ formatUtcDateTime(res.discovered_at) }}</td>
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

        <div class="cp-mobile-cards">
          <div v-for="res in filteredResources" :key="`m:${res.id}`" class="cp-mobile-card">
            <div class="cp-mobile-card-row">
              <strong>{{ res.cloud_name }}</strong>
              <span class="cp-badge">{{ res.resource_type }}</span>
            </div>
            <div class="cp-field-help">{{ res.account_alias || res.account_id }} · {{ res.region }} · {{ res.ipv4 || '无 IPv4' }}</div>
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

    <AccessModal :open="claimOpen" title="认领未分配云端资源" @close="claimOpen = false">
      <form v-if="targetResource" class="cp-form-stack" @submit.prevent="handleClaim" data-testid="claim-resource-form">
        <div class="cp-notice-box">
          <div>资源：<strong>{{ targetResource.cloud_name }}</strong>（{{ targetResource.region }}）</div>
          <div class="cp-field-help"><code>{{ targetResource.cloud_arn }}</code></div>
        </div>

        <div class="cp-field-group">
          <label for="cl-owner">指定归属用户 *</label>
          <select id="cl-owner" v-model="claimForm.owner_user_id" class="cp-select" required data-testid="claim-owner-select">
            <option value="">请选择归属用户…</option>
            <option v-for="u in users" :key="u.id" :value="u.id">
              {{ u.username }} ({{ ROLE_META[u.role].label }})
            </option>
          </select>
        </div>

        <div class="cp-field-group">
          <label for="cl-alias">面板显示别名</label>
          <input id="cl-alias" v-model="claimForm.alias" type="text" class="cp-input" />
        </div>

        <div class="cp-field-group">
          <label for="cl-traffic-rule">关联流量策略 ID（可选）</label>
          <input id="cl-traffic-rule" v-model="claimForm.traffic_rule_id" type="text" class="cp-input" placeholder="留空则使用默认监控策略" />
        </div>

        <label class="cp-check-label">
          <input v-model="claimForm.protection_locked" type="checkbox" data-testid="claim-protection-checkbox" />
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
