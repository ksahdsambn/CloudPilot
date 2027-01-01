<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, generateIdempotencyKey, type ApiSchemas } from '@/api/client'
import { announceStatus, markDataFresh, subscribeSseEvents, useAuthStore } from '@/shell/authStore'
import DataFreshnessBadge from '@/shell/DataFreshnessBadge.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import ComputeModal from '../components/ComputeModal.vue'
import { computeApi } from '../api'
import {
  downloadTextFile,
  formatMoney,
  formatUtcDateTime,
  fromDatetimeLocalValue,
  jobStatusMeta,
  parseTagsInput,
} from '../helpers'
import '../compute.css'

const route = useRoute()
const auth = useAuthStore()
const canWrite = computed(() => auth.canAccess(['super_admin', 'member']))
const isReadonly = computed(() => auth.isReadonly.value)

const loading = ref(true)
const refreshingCatalog = ref(false)
const previewBusy = ref(false)
const submitBusy = ref(false)
const localError = ref<ApiError | null>(null)
const notice = ref('')
const updatedAt = ref<string | null>(null)

const accounts = ref<ApiSchemas['CloudAccount'][]>([])
const regions = ref<ApiSchemas['AccountRegionInfo'][]>([])
const blueprints = ref<ApiSchemas['BlueprintCatalogItem'][]>([])
const bundles = ref<ApiSchemas['BundleCatalogItem'][]>([])
const sshKeys = ref<ApiSchemas['SshKeyItem'][]>([])
const templates = ref<ApiSchemas['LaunchTemplate'][]>([])
const firewallTemplates = ref<ApiSchemas['FirewallTemplate'][]>([])
const trafficRules = ref<ApiSchemas['TrafficRule'][]>([])
const schedules = ref<ApiSchemas['ScheduleRule'][]>([])
const myQuota = ref<ApiSchemas['UserQuota'] | null>(null)

const form = reactive({
  account_id: '',
  region: '',
  availability_zone: '',
  platform: 'linux' as 'linux' | 'windows',
  blueprint_id: '',
  bundle_id: '',
  ip_address_type: 'dualstack' as 'dualstack' | 'ipv4' | 'ipv6',
  ssh_key_id: '',
  generate_new_key: false,
  user_data_script: '',
  name_prefix: 'cp-vm',
  alias_prefix: 'cloud-node',
  count: 1,
  tagsInput: 'ManagedBy=CloudPilot',
  firewall_template_id: '',
  traffic_rule_id: '',
  schedule_id: '',
  ddns_zone_id: '',
  ddns_record_name: '',
  expires_local: '',
  template_id: '',
  protection_locked: true,
  max_price_usd: '',
})

const templateValidationWarnings = ref<string[]>([])
const previewResult = ref<ApiSchemas['InstancePreviewResponse'] | null>(null)
const idempotencyKey = ref<string>(generateIdempotencyKey())

// Follow-up job/batch tracking
const acceptedResult = ref<ApiSchemas['AsyncAccepted'] | null>(null)
const followedBatch = ref<ApiSchemas['BatchDetail'] | null>(null)
const followedJob = ref<ApiSchemas['JobDetail'] | null>(null)

// Inline SSH key modal
const sshModalOpen = ref(false)
const sshModalBusy = ref(false)
const sshDraft = reactive({
  name: '',
  mode: 'generate' as 'generate' | 'import',
  public_key: '',
  is_default: false,
})
const oneTimePem = ref<string | null>(null)
const oneTimePemKeyName = ref('')

// Save as Launch Template modal
const saveTplOpen = ref(false)
const saveTplBusy = ref(false)
const saveTplName = ref('')

let unsubSse: (() => void) | null = null

const selectedRegionInfo = computed(() =>
  regions.value.find((r) => r.region === form.region) ?? null,
)

const availableAzs = computed(() => selectedRegionInfo.value?.availability_zones ?? [])

const filteredBlueprints = computed(() =>
  blueprints.value.filter((b) => b.platform === form.platform && b.is_active !== false),
)

const filteredBundles = computed(() =>
  bundles.value.filter((b) => b.supported_platforms.includes(form.platform)),
)

const selectedBundle = computed(() =>
  filteredBundles.value.find((b) => b.bundle_id === form.bundle_id) ?? null,
)

const regionSshKeys = computed(() =>
  sshKeys.value.filter((k) => !form.region || k.region === form.region),
)

const linuxMissingKey = computed(
  () => form.platform === 'linux' && !form.generate_new_key && !form.ssh_key_id,
)

const priceCeilingExceeded = computed(() => {
  if (!form.max_price_usd.trim() || !selectedBundle.value) return false
  const limitNum = Number(form.max_price_usd.trim())
  if (!Number.isFinite(limitNum) || limitNum < 0) return false
  const scale = selectedBundle.value.price_per_month.scale || 6
  const unitPrice = selectedBundle.value.price_per_month.amount_minor / 10 ** scale
  return unitPrice > limitNum
})

function buildRequestPayload(): ApiSchemas['CreateInstanceRequest'] {
  const maxPriceNum = Number(form.max_price_usd.trim())
  const maxPriceLimit: ApiSchemas['FixedPointMoney'] | undefined =
    form.max_price_usd.trim() && Number.isFinite(maxPriceNum) && maxPriceNum >= 0
      ? {
          amount_minor: Math.round(maxPriceNum * 1_000_000),
          scale: 6,
          currency: selectedBundle.value?.price_per_month.currency || 'USD',
        }
      : undefined

  const ddnsTemplate =
    form.ddns_zone_id.trim() || form.ddns_record_name.trim()
      ? {
          zone_id: form.ddns_zone_id.trim() || undefined,
          record_name: form.ddns_record_name.trim() || undefined,
        }
      : null

  return {
    account_id: form.account_id,
    region: form.region,
    availability_zone: form.availability_zone || null,
    blueprint_id: form.blueprint_id,
    bundle_id: form.bundle_id,
    ip_address_type: form.ip_address_type,
    ssh_key_id: form.platform === 'linux' && !form.generate_new_key ? form.ssh_key_id || null : null,
    generate_new_key: form.platform === 'linux' ? form.generate_new_key : false,
    user_data_script: form.user_data_script.trim() || null,
    name_prefix: form.name_prefix.trim() || 'cp-vm',
    alias_prefix: form.alias_prefix.trim() || null,
    count: Math.max(1, Math.min(20, Number(form.count) || 1)),
    tags: parseTagsInput(form.tagsInput),
    firewall_template_id: form.firewall_template_id || null,
    ddns_binding_template: ddnsTemplate,
    traffic_rule_id: form.traffic_rule_id || null,
    schedule_id: form.schedule_id || null,
    expires_at: fromDatetimeLocalValue(form.expires_local),
    template_id: form.template_id || null,
    protection_locked: form.protection_locked,
    max_price_limit: maxPriceLimit,
  }
}

async function loadAccountRegionsAndCatalog() {
  if (!form.account_id) return
  refreshingCatalog.value = true
  try {
    const regList = await computeApi.listAccountRegions(form.account_id)
    regions.value = regList
    if (!regList.some((r) => r.region === form.region)) {
      form.region = regList[0]?.region || ''
    }
    await loadBundlesAndKeys()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    refreshingCatalog.value = false
  }
}

async function loadBundlesAndKeys() {
  refreshingCatalog.value = true
  try {
    const [bps, bds, keys] = await Promise.all([
      computeApi.listBlueprints({ platform: form.platform }),
      computeApi.listBundles({
        account_id: form.account_id || undefined,
        region: form.region || undefined,
        platform: form.platform,
      }),
      computeApi.listSshKeys({ limit: 100, region: form.region || undefined }),
    ])
    blueprints.value = bps
    bundles.value = bds
    sshKeys.value = keys.items

    if (!bps.some((b) => b.blueprint_id === form.blueprint_id)) {
      form.blueprint_id = bps[0]?.blueprint_id || ''
    }
    if (!bds.some((b) => b.bundle_id === form.bundle_id)) {
      form.bundle_id = bds[0]?.bundle_id || ''
    }
    if (form.ssh_key_id && !keys.items.some((k) => k.id === form.ssh_key_id)) {
      form.ssh_key_id = ''
    }
    updatedAt.value = new Date().toISOString()
    markDataFresh(updatedAt.value)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    refreshingCatalog.value = false
  }
}

async function applyTemplateById(tplId: string) {
  const tpl = templates.value.find((t) => t.id === tplId)
  if (!tpl) return

  const warnings: string[] = []
  if (
    myQuota.value?.allowed_account_ids.length &&
    !myQuota.value.allowed_account_ids.includes(tpl.account_id)
  ) {
    warnings.push(`模板关联账号 ${tpl.account_id} 不在当前用户授权账号范围内`)
  }
  if (
    myQuota.value?.allowed_regions.length &&
    !myQuota.value.allowed_regions.includes(tpl.region)
  ) {
    warnings.push(`模板关联区域 ${tpl.region} 不在当前用户允许区域范围内`)
  }
  if (
    myQuota.value?.allowed_bundles.length &&
    !myQuota.value.allowed_bundles.includes(tpl.bundle_id)
  ) {
    warnings.push(`模板套餐 ${tpl.bundle_id} 不在当前用户允许套餐范围内`)
  }
  if (
    myQuota.value?.allowed_blueprints.length &&
    !myQuota.value.allowed_blueprints.includes(tpl.blueprint_id)
  ) {
    warnings.push(`模板镜像 ${tpl.blueprint_id} 不在当前用户允许镜像范围内`)
  }
  templateValidationWarnings.value = warnings

  form.template_id = tpl.id
  form.account_id = tpl.account_id
  await loadAccountRegionsAndCatalog()
  form.region = tpl.region
  await loadBundlesAndKeys()
  const matchedBp = blueprints.value.find((b) => b.blueprint_id === tpl.blueprint_id)
  if (matchedBp) {
    form.platform = matchedBp.platform
  }
  form.blueprint_id = tpl.blueprint_id
  form.bundle_id = tpl.bundle_id
  if (tpl.ip_address_type) {
    form.ip_address_type = tpl.ip_address_type
  }
  notice.value = `已加载启动模板「${tpl.name} (v${tpl.version})」，请运行创建前预检以核验当前配额。`
}

async function handleSaveTemplate() {
  if (isReadonly.value || !saveTplName.value.trim()) return
  saveTplBusy.value = true
  localError.value = null
  try {
    const created = await computeApi.createTemplate({
      name: saveTplName.value.trim(),
      account_id: form.account_id,
      region: form.region,
      blueprint_id: form.blueprint_id,
      bundle_id: form.bundle_id,
      ip_address_type: form.ip_address_type,
      startup_script: form.user_data_script.trim() || null,
      firewall_template_id: form.firewall_template_id || null,
    })
    templates.value.unshift(created)
    form.template_id = created.id
    saveTplOpen.value = false
    saveTplName.value = ''
    notice.value = `已将当前配置保存为启动模板「${created.name} (v${created.version})」。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    saveTplBusy.value = false
  }
}

async function handleCreateSshKey() {
  if (isReadonly.value || !form.region || !sshDraft.name.trim()) return
  sshModalBusy.value = true
  localError.value = null
  try {
    const created = await computeApi.createSshKey({
      region: form.region,
      name: sshDraft.name.trim(),
      mode: sshDraft.mode,
      public_key: sshDraft.mode === 'import' ? sshDraft.public_key.trim() : null,
      is_default: sshDraft.is_default,
    })
    sshKeys.value.unshift(created)
    form.ssh_key_id = created.id
    form.generate_new_key = false
    if (created.private_download_available) {
      const pem = await computeApi.downloadSshPrivateKey(created.id)
      oneTimePem.value = pem
      oneTimePemKeyName.value = created.name
    } else {
      sshModalOpen.value = false
    }
    sshDraft.name = ''
    sshDraft.public_key = ''
    notice.value = `已创建并选中 SSH 密钥「${created.name}」（指纹：${created.fingerprint}）。`
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    sshModalBusy.value = false
  }
}

async function runPreflightPreview() {
  if (isReadonly.value) return
  previewBusy.value = true
  localError.value = null
  try {
    previewResult.value = await computeApi.previewInstanceCreation(buildRequestPayload())
    announceStatus(
      previewResult.value.eligible ? '预检通过，可提交创建' : '预检发现阻塞项，请查看详情',
      previewResult.value.eligible ? 'polite' : 'assertive',
    )
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    previewBusy.value = false
  }
}

async function submitCreate() {
  if (isReadonly.value || linuxMissingKey.value || priceCeilingExceeded.value) return
  submitBusy.value = true
  localError.value = null
  try {
    const res = await computeApi.createInstances(buildRequestPayload(), idempotencyKey.value)
    acceptedResult.value = res
    notice.value = `已提交实例创建请求（状态：${res.status}，Idempotency-Key: ${idempotencyKey.value}）。`
    announceStatus(notice.value, 'polite')
    await refreshExecutionStatus()
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    submitBusy.value = false
  }
}

function resetIdempotencyKey() {
  idempotencyKey.value = generateIdempotencyKey()
}

async function refreshExecutionStatus() {
  if (!acceptedResult.value) return
  try {
    if (acceptedResult.value.batch_id) {
      followedBatch.value = await computeApi.getBatch(acceptedResult.value.batch_id)
    } else if (acceptedResult.value.job_id) {
      followedJob.value = await computeApi.getJob(acceptedResult.value.job_id)
    }
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  }
}

async function loadInitial() {
  loading.value = true
  localError.value = null
  try {
    const [accRes, quotaRes, tplRes, fwRes, ruleRes, schedRes] = await Promise.all([
      computeApi.listAccounts({ limit: 100, enabled: true }).catch(() => ({ items: [] })),
      computeApi.getMyQuotas().catch(() => null),
      computeApi.listTemplates({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listFirewallTemplates({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listTrafficRules({ limit: 100 }).catch(() => ({ items: [] })),
      computeApi.listSchedules({ limit: 100 }).catch(() => ({ items: [] })),
    ])
    accounts.value = accRes.items
    myQuota.value = quotaRes
    templates.value = tplRes.items
    firewallTemplates.value = fwRes.items
    trafficRules.value = ruleRes.items
    schedules.value = schedRes.items

    if (accRes.items.length > 0 && !form.account_id) {
      form.account_id = accRes.items[0]!.id
      await loadAccountRegionsAndCatalog()
    } else {
      await loadBundlesAndKeys()
    }

    const queryTemplateId = typeof route.query.templateId === 'string' ? route.query.templateId : ''
    if (queryTemplateId) {
      await applyTemplateById(queryTemplateId)
    }
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    loading.value = false
  }
}

watch(
  () => [
    form.account_id,
    form.region,
    form.blueprint_id,
    form.bundle_id,
    form.ip_address_type,
    form.ssh_key_id,
    form.generate_new_key,
    form.count,
    form.name_prefix,
  ],
  () => {
    idempotencyKey.value = generateIdempotencyKey()
  },
)

onMounted(async () => {
  await loadInitial()
  unsubSse = subscribeSseEvents((ev) => {
    if (acceptedResult.value && (ev.event_type.startsWith('job.') || ev.event_type.startsWith('batch.') || ev.event_type.startsWith('instance.'))) {
      void refreshExecutionStatus()
    }
  })
})

onBeforeUnmount(() => {
  unsubSse?.()
})
</script>

<template>
  <div class="cp-compute-page" data-testid="instance-create-view">
    <header class="cp-compute-header">
      <div class="cp-compute-title-group">
        <h1>创建服务器向导</h1>
        <p class="cp-compute-subtitle">
          支持账号/区域/AZ/OS/套餐实时定价来源、启动模板加载与保存、Linux 独立 SSH 密钥隔离、双栈 IPv6 与创建前配额预检。
        </p>
      </div>
      <div class="cp-compute-actions">
        <DataFreshnessBadge :updated-at="updatedAt" label="目录定价" />
        <RouterLink to="/instances" class="cp-btn cp-btn-sm">
          ← 返回服务器列表
        </RouterLink>
      </div>
    </header>

    <ErrorBanner
      :error="localError"
      :allow-retry="Boolean(localError?.retryable)"
      @retry="loadInitial"
      @dismiss="localError = null"
    />

    <div
      v-if="notice"
      class="cp-notice-box cp-notice-success"
      role="status"
      aria-live="polite"
      data-testid="create-notice"
    >
      {{ notice }}
    </div>

    <div v-if="isReadonly" class="cp-notice-box cp-notice-warning" data-testid="readonly-create-banner">
      当前账号角色为只读用户（readonly），禁止创建服务器实例与密钥。
    </div>

    <div v-if="loading" class="cp-card cp-loading-box" role="status">
      正在加载账号、区域、套餐与配额上下文…
    </div>

    <template v-else>
      <!-- Launch Template Loader -->
      <section class="cp-card" aria-label="启动模板加载与保存">
        <div class="cp-compute-header">
          <div>
            <strong>启动模板联动</strong>
            <p class="cp-field-help">应用模板时自动重新核验账号授权、区域可用性与当前用户配额。</p>
          </div>
          <div class="cp-row-actions">
            <select
              v-model="form.template_id"
              class="cp-select"
              style="width: auto; min-width: 220px;"
              aria-label="选择启动模板"
              data-testid="load-template-select"
              @change="applyTemplateById(form.template_id)"
            >
              <option value="">不使用模板（自定义配置）</option>
              <option v-for="tpl in templates" :key="tpl.id" :value="tpl.id">
                {{ tpl.name }} (v{{ tpl.version }} · {{ tpl.region }})
              </option>
            </select>
            <button
              type="button"
              class="cp-btn cp-btn-sm"
              :disabled="!canWrite"
              data-testid="open-save-template-btn"
              @click="saveTplOpen = true"
            >
              保存为模板
            </button>
          </div>
        </div>
        <div
          v-if="templateValidationWarnings.length > 0"
          class="cp-notice-box cp-notice-warning"
          style="margin-top: 10px;"
          data-testid="template-validation-warnings"
        >
          <strong>模板可用性核验警告：</strong>
          <ul style="margin: 4px 0 0 18px;">
            <li v-for="w in templateValidationWarnings" :key="w">{{ w }}</li>
          </ul>
        </div>
      </section>

      <div class="cp-grid-2">
        <!-- Left column: Account, Region, Platform, Blueprint, Bundle -->
        <section class="cp-card cp-form-stack" aria-label="基础计算配置">
          <h2 style="margin: 0; font-size: 16px;">1. 云账号、区域与实例规格</h2>

          <div class="cp-field-group">
            <label for="create-account">授权云账号</label>
            <select
              id="create-account"
              v-model="form.account_id"
              class="cp-select"
              data-testid="create-account-select"
              @change="loadAccountRegionsAndCatalog"
            >
              <option value="" disabled>请选择云账号</option>
              <option v-for="acc in accounts" :key="acc.id" :value="acc.id">
                {{ acc.alias }}
              </option>
            </select>
          </div>

          <div class="cp-grid-2">
            <div class="cp-field-group">
              <label for="create-region">区域</label>
              <select
                id="create-region"
                v-model="form.region"
                class="cp-select"
                data-testid="create-region-select"
                @change="loadBundlesAndKeys"
              >
                <option value="" disabled>请选择区域</option>
                <option v-for="reg in regions" :key="reg.region" :value="reg.region">
                  {{ reg.display_name }} ({{ reg.region }})
                </option>
              </select>
            </div>

            <div class="cp-field-group">
              <label for="create-az">可用区 (AZ)</label>
              <select id="create-az" v-model="form.availability_zone" class="cp-select" data-testid="create-az-select">
                <option value="">自动选择可用区</option>
                <option v-for="az in availableAzs" :key="az" :value="az">
                  {{ az }}
                </option>
              </select>
            </div>
          </div>

          <div class="cp-field-group">
            <label>操作系统平台</label>
            <div class="cp-row-actions">
              <label class="cp-check-label">
                <input
                  v-model="form.platform"
                  type="radio"
                  value="linux"
                  data-testid="platform-linux"
                  @change="loadBundlesAndKeys"
                />
                <span>Linux / Unix（SSH 登录）</span>
              </label>
              <label class="cp-check-label">
                <input
                  v-model="form.platform"
                  type="radio"
                  value="windows"
                  data-testid="platform-windows"
                  @change="loadBundlesAndKeys"
                />
                <span>Windows（RDP 加密口令）</span>
              </label>
            </div>
          </div>

          <div class="cp-field-group">
            <label for="create-blueprint">镜像蓝图 (Blueprint)</label>
            <select id="create-blueprint" v-model="form.blueprint_id" class="cp-select" data-testid="create-blueprint-select">
              <option value="" disabled>请选择可用镜像</option>
              <option v-for="bp in filteredBlueprints" :key="bp.blueprint_id" :value="bp.blueprint_id">
                {{ bp.name }} ({{ bp.type }})
              </option>
            </select>
          </div>

          <div class="cp-field-group">
            <label for="create-bundle">套餐规格 (Bundle)</label>
            <select id="create-bundle" v-model="form.bundle_id" class="cp-select" data-testid="create-bundle-select">
              <option value="" disabled>请选择套餐</option>
              <option v-for="b in filteredBundles" :key="b.bundle_id" :value="b.bundle_id">
                {{ b.name }} — {{ b.cpu_count }} vCPU / {{ b.ram_size_gb }} GiB / {{ b.disk_size_gb }} GB / {{ b.transfer_per_month_gb }} GB 流量 ({{ formatMoney(b.price_per_month) }}/月)
              </option>
            </select>
          </div>

          <div v-if="selectedBundle" class="cp-notice-box cp-notice-primary" data-testid="bundle-pricing-meta">
            <div>
              <strong>{{ selectedBundle.name }}</strong>：{{ selectedBundle.cpu_count }} vCPU · {{ selectedBundle.ram_size_gb }} GiB 内存 · {{ selectedBundle.disk_size_gb }} GB SSD · {{ selectedBundle.transfer_per_month_gb }} GB/月流量
            </div>
            <div class="cp-field-help">
              月费参考：<strong>{{ formatMoney(selectedBundle.price_per_month) }}</strong> · 价格来源：<code>{{ selectedBundle.price_source }}</code> · 更新时间：{{ formatUtcDateTime(selectedBundle.updated_at) }}
            </div>
          </div>

          <div class="cp-field-group">
            <label for="create-max-price">硬性单机月费上限（USD，可选）</label>
            <input
              id="create-max-price"
              v-model="form.max_price_usd"
              type="text"
              class="cp-input"
              placeholder="例如 12.00"
              data-testid="create-max-price"
            />
            <p v-if="priceCeilingExceeded" class="cp-field-error" data-testid="price-ceiling-error">
              当前所选套餐价格超过硬性单机月费上限，系统已阻止提交。
            </p>
          </div>
        </section>

        <!-- Right column: Network, SSH Key, Policies & Metadata -->
        <section class="cp-card cp-form-stack" aria-label="网络、密钥与策略绑定">
          <h2 style="margin: 0; font-size: 16px;">2. 网络类型、SSH 密钥与策略绑定</h2>

          <div class="cp-field-group">
            <label for="create-ip-type">网络协议栈 (Dual-stack IPv6)</label>
            <select id="create-ip-type" v-model="form.ip_address_type" class="cp-select" data-testid="create-ip-type">
              <option value="dualstack">双栈 IPv4 + IPv6 (dualstack)</option>
              <option value="ipv4">仅 IPv4 (ipv4)</option>
              <option value="ipv6">仅 IPv6 (ipv6，注意不支持动态 IPv4 轮换)</option>
            </select>
          </div>

          <!-- SSH Key Section (Linux requires explicit user key or generate_new_key) -->
          <div v-if="form.platform === 'linux'" class="cp-field-group" data-testid="ssh-key-section">
            <div class="cp-compute-header">
              <label for="create-ssh-key">Linux SSH 密钥（禁止回落共享默认密钥）</label>
              <button
                type="button"
                class="cp-btn cp-btn-sm"
                :disabled="!canWrite || !form.region"
                data-testid="open-inline-ssh-modal-btn"
                @click="sshModalOpen = true"
              >
                ＋ 新建或导入密钥
              </button>
            </div>
            <label class="cp-check-label">
              <input v-model="form.generate_new_key" type="checkbox" data-testid="generate-new-key-checkbox" />
              <span>创建时自动生成独立一次性 SSH 密钥对</span>
            </label>
            <select
              v-if="!form.generate_new_key"
              id="create-ssh-key"
              v-model="form.ssh_key_id"
              class="cp-select"
              data-testid="create-ssh-key-select"
            >
              <option value="">请选择本人名下当前区域 SSH 密钥…</option>
              <option v-for="k in regionSshKeys" :key="k.id" :value="k.id">
                {{ k.name }} ({{ k.fingerprint }}){{ k.is_default ? ' [默认]' : '' }}
              </option>
            </select>
            <p v-if="linuxMissingKey" class="cp-field-error" data-testid="linux-key-required-error">
              Linux 实例必须显式选择本人公钥或勾选自动生成独立密钥。
            </p>
          </div>
          <div v-else class="cp-notice-box">
            Windows 实例将通过 AWS 加密返回 <code>passwordData</code>，需使用所选密钥或受控重认证在控制台解密获取 RDP 密码。
          </div>

          <div class="cp-grid-3">
            <div class="cp-field-group">
              <label for="create-name-prefix">云端名称前缀</label>
              <input id="create-name-prefix" v-model="form.name_prefix" type="text" class="cp-input" data-testid="create-name-prefix" />
            </div>
            <div class="cp-field-group">
              <label for="create-alias-prefix">面板别名前缀</label>
              <input id="create-alias-prefix" v-model="form.alias_prefix" type="text" class="cp-input" data-testid="create-alias-prefix" />
            </div>
            <div class="cp-field-group">
              <label for="create-count">创建数量</label>
              <input id="create-count" v-model.number="form.count" type="number" min="1" max="20" class="cp-input" data-testid="create-count" />
            </div>
          </div>

          <div class="cp-grid-2">
            <div class="cp-field-group">
              <label for="create-firewall">防火墙模板</label>
              <select id="create-firewall" v-model="form.firewall_template_id" class="cp-select" data-testid="create-firewall-select">
                <option value="">默认安全组规则</option>
                <option v-for="fw in firewallTemplates" :key="fw.id" :value="fw.id">
                  {{ fw.name }} ({{ fw.rules.length }} 条规则)
                </option>
              </select>
            </div>

            <div class="cp-field-group">
              <label for="create-traffic-rule">流量规则 / 熔断策略</label>
              <select id="create-traffic-rule" v-model="form.traffic_rule_id" class="cp-select" data-testid="create-traffic-rule-select">
                <option value="">不立即绑定流量规则</option>
                <option v-for="r in trafficRules" :key="r.id" :value="r.id">
                  {{ r.scope_type }} · {{ r.action_mode }} ({{ r.id }})
                </option>
              </select>
            </div>
          </div>

          <div class="cp-grid-2">
            <div class="cp-field-group">
              <label for="create-schedule">定时策略</label>
              <select id="create-schedule" v-model="form.schedule_id" class="cp-select">
                <option value="">不绑定定时策略</option>
                <option v-for="s in schedules" :key="s.id" :value="s.id">
                  {{ s.name }} ({{ s.kind }})
                </option>
              </select>
            </div>
            <div class="cp-field-group">
              <label for="create-expires">到期时间 (UTC)</label>
              <input id="create-expires" v-model="form.expires_local" type="datetime-local" class="cp-input" />
            </div>
          </div>

          <div class="cp-grid-2">
            <div class="cp-field-group">
              <label for="create-ddns-zone">DDNS 授权区域 ID（可选）</label>
              <input id="create-ddns-zone" v-model="form.ddns_zone_id" type="text" class="cp-input" placeholder="例如 zone_cf_1" />
            </div>
            <div class="cp-field-group">
              <label for="create-ddns-record">DDNS 主机记录（可选）</label>
              <input id="create-ddns-record" v-model="form.ddns_record_name" type="text" class="cp-input" placeholder="例如 node01.example.com" />
            </div>
          </div>

          <div class="cp-field-group">
            <label for="create-tags">资源标签（key=value 逗号分隔）</label>
            <input id="create-tags" v-model="form.tagsInput" type="text" class="cp-input" />
          </div>

          <div class="cp-field-group">
            <label for="create-userdata">启动脚本（User Data，密文存储且不回显日志）</label>
            <textarea id="create-userdata" v-model="form.user_data_script" rows="3" class="cp-textarea" placeholder="#!/bin/bash..." />
          </div>

          <label class="cp-check-label">
            <input v-model="form.protection_locked" type="checkbox" data-testid="create-protection-locked" />
            <span>创建后默认开启销毁保护锁 (protection_locked=true)</span>
          </label>
        </section>
      </div>

      <!-- Pre-flight Check & Idempotent Submission -->
      <section class="cp-card" aria-label="创建前预检与幂等提交">
        <div class="cp-compute-header">
          <div>
            <strong>3. 创建前配额与能力预检（Pre-flight Check）</strong>
            <p class="cp-field-help">
              当前幂等键 <code>{{ idempotencyKey }}</code>；重试同一创建请求不会重复扣费或重复建机。
            </p>
          </div>
          <DisabledActionHint
            id="create-submit-hint"
            :disabled="!canWrite"
            reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
          >
            <template #default="{ describedBy, disabled }">
              <div class="cp-row-actions" :aria-describedby="describedBy">
                <button
                  type="button"
                  class="cp-btn"
                  :disabled="disabled || previewBusy || !form.account_id || !form.region || !form.blueprint_id || !form.bundle_id"
                  data-testid="preflight-preview-btn"
                  @click="runPreflightPreview"
                >
                  {{ previewBusy ? '预检中…' : '运行配额与能力预检' }}
                </button>
                <button
                  type="button"
                  class="cp-btn cp-btn-primary"
                  :disabled="disabled || submitBusy || linuxMissingKey || priceCeilingExceeded || !form.account_id || !form.region || !form.blueprint_id || !form.bundle_id"
                  data-testid="submit-create-btn"
                  @click="submitCreate"
                >
                  {{ submitBusy ? '提交创建中…' : `确认创建 ${form.count} 台实例` }}
                </button>
                <button
                  type="button"
                  class="cp-btn cp-btn-sm"
                  :disabled="disabled"
                  @click="resetIdempotencyKey"
                >
                  重置幂等键
                </button>
              </div>
            </template>
          </DisabledActionHint>
        </div>

        <div
          v-if="previewResult"
          class="cp-notice-box"
          :class="previewResult.eligible ? 'cp-notice-success' : 'cp-notice-danger'"
          style="margin-top: 12px;"
          data-testid="preflight-result-box"
        >
          <div>
            <strong>预检结论：{{ previewResult.eligible ? '通过（可创建）' : '被拦截（存在阻塞项）' }}</strong>
            · 数量：{{ previewResult.count }} 台
            · 预估月费：{{ previewResult.price_available ? formatMoney(previewResult.estimated_monthly_cost) : '价格暂不可用' }}
            · AWS Service Quota：{{ previewResult.aws_service_quota_ok === false ? '超限风险' : previewResult.aws_service_quota_ok === true ? '充足' : '未返回/待确认' }}
          </div>
          <div class="cp-field-help" style="margin-top: 4px;">
            创建后预计剩余实例配额：{{ previewResult.quota_after.instances.remaining }} / {{ previewResult.quota_after.instances.limit }}
            · 当日剩余创建：{{ previewResult.quota_after.daily_creates.remaining }}
          </div>
          <ul v-if="previewResult.blockers.length > 0" style="margin: 6px 0 0 18px;">
            <li v-for="b in previewResult.blockers" :key="b">{{ b }}</li>
          </ul>
        </div>
      </section>

      <!-- Job / Batch Progress Follow -->
      <section
        v-if="acceptedResult"
        class="cp-card"
        aria-label="创建任务执行进度"
        data-testid="create-progress-panel"
      >
        <div class="cp-compute-header">
          <div>
            <strong>创建任务追踪</strong>
            <p class="cp-field-help">
              状态 URL：<code>{{ acceptedResult.status_url }}</code> · Batch ID：<code>{{ acceptedResult.batch_id || '—' }}</code> · Job ID：<code>{{ acceptedResult.job_id || '—' }}</code>
            </p>
          </div>
          <div class="cp-row-actions">
            <button type="button" class="cp-btn cp-btn-sm" data-testid="refresh-create-progress-btn" @click="refreshExecutionStatus">
              刷新进度
            </button>
            <RouterLink to="/automation/jobs" class="cp-btn cp-btn-sm">
              前往任务队列
            </RouterLink>
          </div>
        </div>

        <div v-if="followedJob" style="margin-top: 10px;">
          <span :class="jobStatusMeta(followedJob.status).badgeClass">
            {{ jobStatusMeta(followedJob.status).label }}
          </span>
          <span style="margin-left: 8px;">尝试次数：{{ followedJob.attempt_count }} / {{ followedJob.max_attempts }}</span>
          <span v-if="followedJob.error_message" class="cp-field-error" style="margin-left: 8px;">
            {{ followedJob.error_message }}
          </span>
        </div>

        <div v-if="followedBatch" class="cp-table-wrap" style="margin-top: 10px;">
          <table class="cp-table">
            <thead>
              <tr>
                <th>实例 ID</th>
                <th>Job ID</th>
                <th>状态</th>
                <th>详情</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in followedBatch.items" :key="item.job_id">
                <td><RouterLink :to="`/instances/${item.instance_id}`">{{ item.instance_id }}</RouterLink></td>
                <td><code>{{ item.job_id }}</code></td>
                <td>
                  <span :class="jobStatusMeta(item.status).badgeClass">
                    {{ jobStatusMeta(item.status).label }}
                  </span>
                </td>
                <td>{{ item.error_message || '—' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </template>

    <!-- Inline SSH Key Modal -->
    <ComputeModal
      :open="sshModalOpen"
      :title="`为区域 ${form.region} 新建/导入 SSH 密钥`"
      @close="sshModalOpen = false; oneTimePem = null"
    >
      <div v-if="oneTimePem" class="cp-form-stack" data-testid="one-time-pem-box">
        <div class="cp-notice-box cp-notice-warning">
          <strong>一次性私钥下载提示：</strong> 私钥仅在创建后展示并允许下载一次，关闭后服务端立即清除，永不再次回显！
        </div>
        <pre class="cp-code-box">{{ oneTimePem }}</pre>
        <div class="cp-row-actions">
          <button
            type="button"
            class="cp-btn cp-btn-primary"
            @click="downloadTextFile(`${oneTimePemKeyName || 'cloudpilot'}.pem`, oneTimePem, 'application/x-pem-file')"
          >
            下载 .pem 私钥文件
          </button>
          <button type="button" class="cp-btn" @click="sshModalOpen = false; oneTimePem = null">
            我已妥善保存
          </button>
        </div>
      </div>

      <form v-else class="cp-form-stack" @submit.prevent="handleCreateSshKey">
        <div class="cp-field-group">
          <label for="inline-ssh-name">密钥名称</label>
          <input id="inline-ssh-name" v-model="sshDraft.name" type="text" class="cp-input" required placeholder="例如 my-sg-key" />
        </div>
        <div class="cp-field-group">
          <label>创建方式</label>
          <div class="cp-row-actions">
            <label class="cp-check-label">
              <input v-model="sshDraft.mode" type="radio" value="generate" />
              <span>平台生成密钥对（一次性下载私钥）</span>
            </label>
            <label class="cp-check-label">
              <input v-model="sshDraft.mode" type="radio" value="import" />
              <span>导入自有公钥</span>
            </label>
          </div>
        </div>
        <div v-if="sshDraft.mode === 'import'" class="cp-field-group">
          <label for="inline-ssh-pubkey">OpenSSH 公钥内容</label>
          <textarea id="inline-ssh-pubkey" v-model="sshDraft.public_key" rows="3" class="cp-textarea" required placeholder="ssh-ed25519 AAAA..." />
        </div>
        <label class="cp-check-label">
          <input v-model="sshDraft.is_default" type="checkbox" />
          <span>设为该区域默认密钥</span>
        </label>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="sshModalOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="sshModalBusy">
            {{ sshModalBusy ? '创建中…' : '保存密钥' }}
          </button>
        </div>
      </form>
    </ComputeModal>

    <!-- Save as Template Modal -->
    <ComputeModal :open="saveTplOpen" title="将当前配置保存为启动模板" @close="saveTplOpen = false">
      <form class="cp-form-stack" @submit.prevent="handleSaveTemplate">
        <div class="cp-field-group">
          <label for="save-tpl-name">模板名称</label>
          <input id="save-tpl-name" v-model="saveTplName" type="text" class="cp-input" required placeholder="例如 新加坡双栈 Ubuntu 模板" />
        </div>
        <p class="cp-field-help">
          启动脚本将加密存储，后续查看模板仅展示 SHA-256 摘要，不回显明文。
        </p>
        <div class="cp-row-actions" style="justify-content: flex-end;">
          <button type="button" class="cp-btn" @click="saveTplOpen = false">取消</button>
          <button type="submit" class="cp-btn cp-btn-primary" :disabled="saveTplBusy" data-testid="confirm-save-template-btn">
            {{ saveTplBusy ? '保存中…' : '确认保存模板' }}
          </button>
        </div>
      </form>
    </ComputeModal>
  </div>
</template>

