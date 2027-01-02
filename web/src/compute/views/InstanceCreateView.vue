<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { ApiError, generateIdempotencyKey, type ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import OsIcon from '@/components/OsIcon.vue'
import { announceStatus, markDataFresh, subscribeSseEvents, useAuthStore } from '@/shell/authStore'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import ErrorBanner from '@/shell/ErrorBanner.vue'
import PageHeader from '@/shell/PageHeader.vue'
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
const invalidationNotice = ref('')
const updatedAt = ref<string | null>(null)
const mobileSummaryOpen = ref(false)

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

const selectedBlueprint = computed(() =>
  filteredBlueprints.value.find((b) => b.blueprint_id === form.blueprint_id) ?? null,
)

const selectedAccount = computed(() =>
  accounts.value.find((a) => a.id === form.account_id) ?? null,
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

const estimatedTotalCost = computed(() => {
  if (!selectedBundle.value) return null
  const m = selectedBundle.value.price_per_month
  const cnt = Math.max(1, Math.min(20, Number(form.count) || 1))
  return {
    amount_minor: m.amount_minor * cnt,
    scale: m.scale,
    currency: m.currency,
  }
})

function focusFieldById(id: string) {
  if (typeof document === 'undefined') return
  const el = document.getElementById(id)
  if (el) {
    el.scrollIntoView?.({ behavior: 'smooth', block: 'center' })
    el.focus()
  }
}

function formatBlockerLabel(code: string): string {
  const map: Record<string, string> = {
    no_user_quota_configured: '当前用户尚未配置可用配额策略，请先在「用户与配额」页面配置允许的区域、套餐及实例上限。',
    user_quota_expired: '当前用户配额已过期，请联系管理员续期后再创建。',
    region_not_in_user_quota: '所选区域不在当前用户的配额白名单内。',
    bundle_not_in_user_quota: '所选套餐规格不在当前用户的配额白名单内。',
    blueprint_not_in_user_quota: '所选操作系统镜像不在当前用户的配额白名单内。',
    bundle_price_exceeds_user_max_bundle_price: '所选套餐月费超过用户允许的单台价格上限。',
    bundle_price_exceeds_request_max_price_limit: '所选套餐月费超过本次请求设置的最高价格上限。',
    quota_exceeded_instances: '本次创建数量超出用户可用实例总数配额。',
    quota_exceeded_daily_creates: '本次创建数量超出用户今日新建次数配额。',
    price_unavailable_for_ceiling_check: '套餐价格暂不可用，无法执行价格上限核验。',
    account_not_enabled: '所选云账号未启用或不存在。',
    region_not_discovered: '所选区域尚未完成同步发现。',
    linux_requires_ssh_key: 'Linux 实例必须选择已有 SSH 密钥或勾选创建时生成新密钥。',
    ssh_key_not_found: '所选 SSH 密钥在当前区域下不存在或无权访问。',
    invalid_ssh_key_id: 'SSH 密钥 ID 格式无效。',
    template_not_found_or_unauthorized: '所选启动模板不存在或无权访问。',
    invalid_template_id: '启动模板 ID 格式无效。',
    bundle_not_available_in_region: '所选套餐在当前区域不可用。',
    blueprint_not_found: '所选系统镜像不存在或不可用。',
    grant_missing_or_expired: '当前账号/区域授权已失效或未分配。',
    aws_service_quota_exceeded: 'AWS 区域 Lightsail Service Quota 不足。',
  }
  return map[code] || code
}

function resolveBlockerFieldId(blockerText: string): string | null {
  const lower = blockerText.toLowerCase()
  if (lower.includes('ssh') || lower.includes('密钥')) return 'create-ssh-key'
  if (lower.includes('region') || lower.includes('区域')) return 'create-region'
  if (lower.includes('account') || lower.includes('账号')) return 'create-account'
  if (lower.includes('bundle') || lower.includes('套餐')) return 'create-bundle'
  if (lower.includes('blueprint') || lower.includes('镜像')) return 'create-blueprint'
  if (lower.includes('price') || lower.includes('费用') || lower.includes('预算')) return 'create-max-price'
  if (lower.includes('no_user_quota') || lower.includes('quota') || lower.includes('配额') || lower.includes('数量')) return 'create-count'
  return null
}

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
  const changedItems: string[] = []
  try {
    const regList = await computeApi.listAccountRegions(form.account_id)
    regions.value = regList
    if (form.region && !regList.some((r) => r.region === form.region)) {
      changedItems.push('区域')
      form.region = regList[0]?.region || ''
      form.availability_zone = ''
    } else if (!form.region) {
      form.region = regList[0]?.region || ''
    }
    await loadBundlesAndKeys(changedItems)
  } catch (err) {
    if (err instanceof ApiError) localError.value = err
  } finally {
    refreshingCatalog.value = false
  }
}

async function loadBundlesAndKeys(existingChanges: string[] = []) {
  refreshingCatalog.value = true
  const changedItems = [...existingChanges]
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

    if (form.blueprint_id && !bps.some((b) => b.blueprint_id === form.blueprint_id)) {
      changedItems.push('镜像蓝图')
      form.blueprint_id = bps[0]?.blueprint_id || ''
    } else if (!form.blueprint_id) {
      form.blueprint_id = bps[0]?.blueprint_id || ''
    }

    if (form.bundle_id && !bds.some((b) => b.bundle_id === form.bundle_id)) {
      changedItems.push('套餐规格')
      form.bundle_id = bds[0]?.bundle_id || ''
    } else if (!form.bundle_id) {
      form.bundle_id = bds[0]?.bundle_id || ''
    }

    if (form.ssh_key_id && !keys.items.some((k) => k.id === form.ssh_key_id)) {
      changedItems.push('SSH 密钥')
      form.ssh_key_id = ''
    }

    if (changedItems.length > 0) {
      invalidationNotice.value = `依赖项变更已自动重置不兼容选项：${changedItems.join('、')}，请确认并重新运行预检。`
      previewResult.value = null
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
  invalidationNotice.value = ''
  previewResult.value = null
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
  if (
    isReadonly.value ||
    linuxMissingKey.value ||
    priceCeilingExceeded.value ||
    (previewResult.value && !previewResult.value.eligible)
  ) {
    return
  }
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
    const isLifecycleBatch =
      Boolean(acceptedResult.value.batch_id) &&
      Boolean(acceptedResult.value.status_url?.startsWith('/api/v1/batches/'))
    if (isLifecycleBatch && acceptedResult.value.batch_id) {
      followedBatch.value = await computeApi.getBatch(acceptedResult.value.batch_id)
    } else if (acceptedResult.value.job_id) {
      followedJob.value = await computeApi.getJob(acceptedResult.value.job_id)
    } else if (acceptedResult.value.batch_id) {
      followedBatch.value = await computeApi.getBatch(acceptedResult.value.batch_id)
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
    form.availability_zone,
    form.blueprint_id,
    form.bundle_id,
    form.ip_address_type,
    form.ssh_key_id,
    form.generate_new_key,
    form.count,
    form.name_prefix,
    form.max_price_usd,
    form.firewall_template_id,
    form.traffic_rule_id,
    form.schedule_id,
    form.expires_local,
    form.protection_locked,
  ],
  () => {
    idempotencyKey.value = generateIdempotencyKey()
    if (previewResult.value) {
      previewResult.value = null
    }
  },
)

onMounted(async () => {
  await loadInitial()
  unsubSse = subscribeSseEvents((ev) => {
    if (
      acceptedResult.value &&
      (ev.event_type.startsWith('job.') ||
        ev.event_type.startsWith('batch.') ||
        ev.event_type.startsWith('instance.'))
    ) {
      void refreshExecutionStatus()
    }
  })
})

onBeforeUnmount(() => {
  unsubSse?.()
  oneTimePem.value = null
  oneTimePemKeyName.value = ''
})
</script>

<template>
  <div class="cp-page cp-compute-page cp-create-page" data-testid="instance-create-view">
    <PageHeader
      title="创建服务器"
      subtitle="选择授权云账号、区域规格与网络安全策略，完成配额预检后幂等提交。"
      back-to="/instances"
      back-label="服务器"
      breadcrumb="创建服务器"
    />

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

    <div
      v-if="invalidationNotice"
      class="cp-notice-box cp-notice-warning"
      role="status"
    >
      {{ invalidationNotice }}
    </div>

    <div v-if="isReadonly" class="cp-notice-box cp-notice-warning" data-testid="readonly-create-banner">
      当前账号角色为只读用户（readonly），禁止创建服务器实例与密钥。
    </div>

    <!-- Loading Skeleton -->
    <div v-if="loading" class="cp-create-layout" role="status" aria-label="正在加载创建上下文">
      <div class="cp-skeleton-card" style="min-height: 420px;">
        <div class="cp-skeleton-line" style="width: 40%;" />
        <div class="cp-skeleton-row" />
        <div class="cp-skeleton-row" />
        <div class="cp-skeleton-row" />
      </div>
      <div class="cp-skeleton-card" style="min-height: 320px;">
        <div class="cp-skeleton-line" style="width: 55%;" />
        <div class="cp-skeleton-row" />
      </div>
    </div>

    <template v-else>
      <div class="cp-create-layout">
        <!-- Left Main Column: 3 Business Groups -->
        <div class="cp-create-main">
          <!-- Group 1: Account, Region, OS, Bundle, Template, Naming -->
          <section class="cp-card cp-form-stack" aria-label="基础配置与模板">
            <div class="cp-compute-header">
              <div>
                <h2 class="cp-card-title" style="font-size: 20px; line-height: 28px;">
                  1. 位置、系统与套餐规格
                </h2>
                <p class="cp-field-help">依赖项变更时将自动校验授权范围并提示重新确认。</p>
              </div>

              <div class="cp-row-actions">
                <select
                  v-model="form.template_id"
                  class="cp-select"
                  style="width: auto; min-width: 200px;"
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
              data-testid="template-validation-warnings"
            >
              <strong>模板可用性核验警告：</strong>
              <ul style="margin: 4px 0 0 18px;">
                <li v-for="w in templateValidationWarnings" :key="w">{{ w }}</li>
              </ul>
            </div>

            <div v-if="accounts.length === 0" class="cp-notice-box cp-notice-warning">
              当前没有已启用且获授权的云账号，请联系管理员在「云账号管理」中启用并授权。
            </div>

            <div class="cp-grid-3">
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

              <div class="cp-field-group">
                <label for="create-region">区域</label>
                <select
                  id="create-region"
                  v-model="form.region"
                  class="cp-select"
                  data-testid="create-region-select"
                  @change="loadBundlesAndKeys()"
                >
                  <option value="" disabled>
                    {{ regions.length === 0 ? '目录未返回区域' : '请选择区域' }}
                  </option>
                  <option v-for="reg in regions" :key="reg.region" :value="reg.region">
                    {{ reg.display_name }} ({{ reg.region }})
                  </option>
                </select>
              </div>

              <div class="cp-field-group">
                <label for="create-az">可用区 (AZ)</label>
                <select
                  id="create-az"
                  v-model="form.availability_zone"
                  class="cp-select"
                  data-testid="create-az-select"
                >
                  <option value="">自动选择可用区</option>
                  <option v-for="az in availableAzs" :key="az" :value="az">
                    {{ az }}
                  </option>
                </select>
              </div>
            </div>

            <div class="cp-grid-2">
              <div class="cp-field-group">
                <label>操作系统平台</label>
                <div class="cp-row-actions">
                  <label class="cp-check-label">
                    <input
                      v-model="form.platform"
                      type="radio"
                      value="linux"
                      data-testid="platform-linux"
                      @change="loadBundlesAndKeys()"
                    />
                    <span>Linux / Unix（SSH）</span>
                  </label>
                  <label class="cp-check-label">
                    <input
                      v-model="form.platform"
                      type="radio"
                      value="windows"
                      data-testid="platform-windows"
                      @change="loadBundlesAndKeys()"
                    />
                    <span>Windows（RDP）</span>
                  </label>
                </div>
              </div>

              <div class="cp-field-group">
                <label for="create-blueprint">镜像蓝图 (Blueprint)</label>
                <select
                  id="create-blueprint"
                  v-model="form.blueprint_id"
                  class="cp-select"
                  data-testid="create-blueprint-select"
                >
                  <option value="" disabled>
                    {{ filteredBlueprints.length === 0 ? '目录未返回可用镜像' : '请选择可用镜像' }}
                  </option>
                  <option v-for="bp in filteredBlueprints" :key="bp.blueprint_id" :value="bp.blueprint_id">
                    {{ bp.name }} ({{ bp.type }})
                  </option>
                </select>
              </div>
            </div>

            <!-- Bundle Cards + Synchronized Select -->
            <div class="cp-field-group">
              <div class="cp-compute-header">
                <label for="create-bundle">套餐规格 (Bundle)</label>
                <select
                  id="create-bundle"
                  v-model="form.bundle_id"
                  class="cp-select"
                  style="width: auto; min-width: 240px;"
                  data-testid="create-bundle-select"
                >
                  <option value="" disabled>
                    {{ filteredBundles.length === 0 ? '当前区域暂无可用套餐' : '请选择套餐' }}
                  </option>
                  <option v-for="b in filteredBundles" :key="b.bundle_id" :value="b.bundle_id">
                    {{ b.name }} — {{ b.cpu_count }} vCPU / {{ b.ram_size_gb }} GiB / {{ b.disk_size_gb }} GB ({{ formatMoney(b.price_per_month) }}/月)
                  </option>
                </select>
              </div>

              <div v-if="filteredBundles.length === 0" class="cp-notice-box cp-notice-warning">
                当前账号、区域与平台组合下未返回可用套餐。
              </div>
              <div v-else class="cp-bundle-cards-grid" role="radiogroup" aria-label="套餐规格卡片选择">
                <button
                  v-for="b in filteredBundles"
                  :key="b.bundle_id"
                  type="button"
                  role="radio"
                  :aria-checked="form.bundle_id === b.bundle_id"
                  class="cp-bundle-card"
                  :class="{ 'is-selected': form.bundle_id === b.bundle_id }"
                  @click="form.bundle_id = b.bundle_id"
                >
                  <div class="cp-bundle-card-top">
                    <strong>{{ b.name }}</strong>
                    <span v-if="form.bundle_id === b.bundle_id" class="cp-bundle-check" aria-hidden="true">
                      <CpIcon name="check" :size="14" />
                    </span>
                  </div>
                  <div class="cp-bundle-card-specs cp-num">
                    {{ b.cpu_count }} vCPU · {{ b.ram_size_gb }} GiB · {{ b.disk_size_gb }} GB · {{ b.transfer_per_month_gb }} GB/月
                  </div>
                  <div class="cp-bundle-card-price cp-num">
                    <strong>{{ formatMoney(b.price_per_month) }}/月</strong>
                    <span>{{ b.price_source }} · {{ formatUtcDateTime(b.updated_at).slice(0, 10) }}</span>
                  </div>
                </button>
              </div>

              <div v-if="selectedBundle" class="cp-notice-box cp-notice-primary" data-testid="bundle-pricing-meta">
                <strong>{{ selectedBundle.name }}</strong>：{{ selectedBundle.cpu_count }} vCPU · {{ selectedBundle.ram_size_gb }} GiB 内存 · {{ selectedBundle.disk_size_gb }} GB SSD · {{ selectedBundle.transfer_per_month_gb }} GB/月流量 ·
                月费 <strong>{{ formatMoney(selectedBundle.price_per_month) }}</strong> ·
                价格来源 <code>{{ selectedBundle.price_source }}</code> · 更新 {{ formatUtcDateTime(selectedBundle.updated_at) }}
              </div>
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
                <label for="create-count">创建数量 (1–20)</label>
                <input id="create-count" v-model.number="form.count" type="number" min="1" max="20" class="cp-input" data-testid="create-count" />
              </div>
            </div>
          </section>

          <!-- Group 2: Network, SSH Key, Scripts, Firewall, DDNS, Policies -->
          <section class="cp-card cp-form-stack" aria-label="网络、密钥与自动化策略">
            <h2 class="cp-card-title" style="font-size: 20px; line-height: 28px;">
              2. 网络安全、密钥与策略绑定
            </h2>

            <div class="cp-grid-2">
              <div class="cp-field-group">
                <label for="create-ip-type">网络协议栈 (Dual-stack IPv6)</label>
                <select id="create-ip-type" v-model="form.ip_address_type" class="cp-select" data-testid="create-ip-type">
                  <option value="dualstack">双栈 IPv4 + IPv6 (dualstack)</option>
                  <option value="ipv4">仅 IPv4 (ipv4)</option>
                  <option value="ipv6">仅 IPv6 (ipv6，不支持动态 IPv4 轮换)</option>
                </select>
              </div>

              <div class="cp-field-group">
                <label for="create-max-price">硬性单机月费上限（USD，可选）</label>
                <input
                  id="create-max-price"
                  v-model="form.max_price_usd"
                  type="text"
                  class="cp-input"
                  placeholder="例如 12.00"
                  :aria-invalid="priceCeilingExceeded ? 'true' : undefined"
                  data-testid="create-max-price"
                />
                <p v-if="priceCeilingExceeded" class="cp-field-error" data-testid="price-ceiling-error">
                  当前所选套餐价格超过硬性单机月费上限，系统已阻止提交。
                </p>
              </div>
            </div>

            <!-- SSH Key Section -->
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
                :aria-invalid="linuxMissingKey ? 'true' : undefined"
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
              Windows 实例将通过 AWS 加密返回 <code>passwordData</code>，需使用所选密钥或受控重认证在连接抽屉解密获取 RDP 密码。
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
              <textarea
                id="create-userdata"
                v-model="form.user_data_script"
                rows="4"
                class="cp-textarea cp-mono cp-userdata-editor"
                placeholder="#!/bin/bash..."
              />
            </div>

            <label class="cp-check-label">
              <input v-model="form.protection_locked" type="checkbox" data-testid="create-protection-locked" />
              <span>创建后默认开启销毁保护锁 (protection_locked=true)</span>
            </label>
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
                <p class="cp-field-help cp-num">
                  状态 URL：<code>{{ acceptedResult.status_url }}</code> · Batch ID：<code>{{ acceptedResult.batch_id || '—' }}</code> · Job ID：<code>{{ acceptedResult.job_id || '—' }}</code>
                </p>
              </div>
              <div class="cp-row-actions">
                <button type="button" class="cp-btn cp-btn-sm" data-testid="refresh-create-progress-btn" @click="refreshExecutionStatus">
                  刷新进度
                </button>
                <RouterLink
                  :to="acceptedResult.job_id ? `/automation/jobs/${acceptedResult.job_id}` : '/automation/jobs'"
                  class="cp-btn cp-btn-sm cp-btn-primary"
                >
                  查看任务详情 ↗
                </RouterLink>
              </div>
            </div>

            <div v-if="followedJob" style="margin-top: 10px;">
              <span :class="jobStatusMeta(followedJob.status).badgeClass">
                {{ jobStatusMeta(followedJob.status).label }}
              </span>
              <span class="cp-num" style="margin-left: 8px;">尝试次数：{{ followedJob.attempt_count }} / {{ followedJob.max_attempts }}</span>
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
        </div>

        <!-- Right Sticky Summary Card (Group 3: Summary, Preflight & Idempotent Submit) -->
        <aside class="cp-create-summary-col" aria-label="配置摘要与创建预检">
          <div class="cp-card cp-create-summary-card">
            <div class="cp-summary-head">
              <div class="cp-summary-title-row">
                <OsIcon :platform="form.platform" :blueprint-id="form.blueprint_id" :size="32" />
                <div>
                  <h2 class="cp-card-title" style="font-size: 18px; line-height: 24px;">3. 配置摘要与预检</h2>
                  <p class="cp-field-help">{{ selectedBlueprint?.name || '未选择镜像' }}</p>
                </div>
              </div>
              <button
                type="button"
                class="cp-btn cp-btn-sm cp-btn-ghost cp-mobile-summary-toggle"
                :aria-expanded="mobileSummaryOpen"
                @click="mobileSummaryOpen = !mobileSummaryOpen"
              >
                {{ mobileSummaryOpen ? '收起摘要' : '展开摘要' }}
              </button>
            </div>

            <div class="cp-summary-body" :class="{ 'is-mobile-open': mobileSummaryOpen }">
              <dl class="cp-summary-kv">
                <div><dt>云账号</dt><dd>{{ selectedAccount?.alias || '—' }}</dd></div>
                <div><dt>区域 / AZ</dt><dd class="cp-num">{{ form.region || '—' }} {{ form.availability_zone ? `/ ${form.availability_zone}` : '' }}</dd></div>
                <div><dt>套餐规格</dt><dd>{{ selectedBundle ? `${selectedBundle.name} (${selectedBundle.cpu_count}C/${selectedBundle.ram_size_gb}G)` : '—' }}</dd></div>
                <div><dt>数量</dt><dd class="cp-num">{{ form.count }} 台</dd></div>
                <div>
                  <dt>预估月费</dt>
                  <dd class="cp-num">
                    <strong>{{ estimatedTotalCost ? formatMoney(estimatedTotalCost) : '待确认' }}</strong>
                  </dd>
                </div>
                <div v-if="myQuota">
                  <dt>可用实例配额</dt>
                  <dd class="cp-num">剩余 {{ myQuota.instances.remaining }} / {{ myQuota.instances.limit }}（今日剩 {{ myQuota.daily_creates.remaining }}）</dd>
                </div>
              </dl>

              <div class="cp-idemp-note">
                <span>幂等键：<code>{{ idempotencyKey.slice(0, 14) }}…</code></span>
                <button
                  type="button"
                  class="cp-btn cp-btn-sm cp-btn-ghost"
                  :disabled="!canWrite"
                  @click="resetIdempotencyKey"
                >
                  重置
                </button>
              </div>

              <!-- Preflight Result Box -->
              <div
                v-if="previewResult"
                class="cp-notice-box"
                :class="previewResult.eligible ? 'cp-notice-success' : 'cp-notice-danger'"
                data-testid="preflight-result-box"
              >
                <div>
                  <strong>预检结论：{{ previewResult.eligible ? '通过（可创建）' : '被拦截（存在阻塞项）' }}</strong>
                </div>
                <div class="cp-field-help cp-num" style="margin-top: 4px;">
                  数量 {{ previewResult.count }} 台 · 预估月费 {{ previewResult.price_available ? formatMoney(previewResult.estimated_monthly_cost) : '价格暂不可用' }} · AWS Service Quota：{{ previewResult.aws_service_quota_ok === false ? '超限风险' : previewResult.aws_service_quota_ok === true ? '充足' : '待确认' }}
                </div>
                <div class="cp-field-help cp-num" style="margin-top: 2px;">
                  创建后剩余配额：{{ previewResult.quota_after.instances.remaining }} / {{ previewResult.quota_after.instances.limit }} · 当日剩余 {{ previewResult.quota_after.daily_creates.remaining }}
                </div>
                <ul v-if="previewResult.blockers.length > 0" class="cp-blocker-list">
                  <li v-for="b in previewResult.blockers" :key="b">
                    <span>{{ formatBlockerLabel(b) }}</span>
                    <button
                      v-if="resolveBlockerFieldId(b)"
                      type="button"
                      class="cp-blocker-jump-btn"
                      @click="focusFieldById(resolveBlockerFieldId(b)!)"
                    >
                      定位字段
                    </button>
                  </li>
                </ul>
              </div>
            </div>

            <DisabledActionHint
              id="create-submit-hint"
              :disabled="!canWrite"
              reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
            >
              <template #default="{ describedBy, disabled }">
                <div class="cp-summary-actions" :aria-describedby="describedBy">
                  <button
                    type="button"
                    class="cp-btn"
                    style="width: 100%;"
                    :disabled="disabled || previewBusy || !form.account_id || !form.region || !form.blueprint_id || !form.bundle_id"
                    data-testid="preflight-preview-btn"
                    @click="runPreflightPreview"
                  >
                    {{ previewBusy ? '预检中…' : '运行配额与能力预检' }}
                  </button>
                  <button
                    type="button"
                    class="cp-btn cp-btn-primary cp-btn-hero"
                    style="width: 100%;"
                    :disabled="disabled || submitBusy || linuxMissingKey || priceCeilingExceeded || Boolean(previewResult && !previewResult.eligible) || !form.account_id || !form.region || !form.blueprint_id || !form.bundle_id"
                    data-testid="submit-create-btn"
                    @click="submitCreate"
                  >
                    {{ submitBusy ? '提交创建中…' : `创建 ${form.count} 台服务器` }}
                  </button>
                </div>
              </template>
            </DisabledActionHint>
          </div>
        </aside>
      </div>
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

<style scoped>
.cp-create-layout {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 360px;
  gap: 20px;
  align-items: start;
}

.cp-create-main {
  display: flex;
  flex-direction: column;
  gap: 20px;
  min-width: 0;
}

.cp-create-summary-col {
  position: sticky;
  top: 20px;
  min-width: 0;
}

.cp-create-summary-card {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.cp-summary-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.cp-summary-title-row {
  display: flex;
  align-items: center;
  gap: 10px;
}

.cp-mobile-summary-toggle {
  display: none;
}

.cp-summary-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.cp-summary-kv {
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.cp-summary-kv > div {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 12px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--cp-border, #e3eaf0);
}

.cp-summary-kv dt {
  font-size: 13px;
  color: var(--cp-text-muted, #526176);
}

.cp-summary-kv dd {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  color: var(--cp-text, #080b0d);
  text-align: right;
}

.cp-idemp-note {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 12px;
  color: var(--cp-text-muted, #526176);
}

.cp-summary-actions {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.cp-bundle-cards-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.cp-bundle-card {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 14px 16px;
  border-radius: 14px;
  border: 1px solid var(--cp-border, #e3eaf0);
  background: var(--cp-surface, #ffffff);
  color: var(--cp-text, #080b0d);
  text-align: left;
  cursor: pointer;
  transition: border-color 140ms ease, background-color 140ms ease;
}

.cp-bundle-card:hover {
  border-color: var(--cp-primary-border, #007967);
}

.cp-bundle-card.is-selected {
  background: var(--cp-primary-bg, #d5fbef);
  border-color: var(--cp-primary, #005747);
  box-shadow: inset 0 0 0 1px var(--cp-primary, #005747);
}

.cp-bundle-card-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.cp-bundle-check {
  width: 22px;
  height: 22px;
  border-radius: 999px;
  background: var(--cp-primary, #005747);
  color: #ffffff;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.cp-bundle-card-specs {
  font-size: 13px;
  color: var(--cp-text-secondary, #303b50);
}

.cp-bundle-card-price {
  margin-top: auto;
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  font-size: 13px;
}

.cp-bundle-card-price span {
  font-size: 11px;
  color: var(--cp-text-muted, #526176);
}

.cp-userdata-editor {
  max-height: 220px;
  overflow-y: auto;
  font-size: 13px;
}

.cp-blocker-list {
  margin: 8px 0 0 18px;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.cp-blocker-jump-btn {
  margin-left: 8px;
  border: 0;
  background: transparent;
  color: var(--cp-primary, #005747);
  font-weight: 700;
  text-decoration: underline;
  cursor: pointer;
  padding: 0;
}

@media (max-width: 1279px) {
  .cp-create-layout {
    grid-template-columns: minmax(0, 1fr);
  }
  .cp-create-summary-col {
    position: static;
  }
  .cp-bundle-cards-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 767px) {
  .cp-create-page {
    padding-bottom: 132px;
  }
  .cp-bundle-cards-grid {
    grid-template-columns: minmax(0, 1fr);
  }
  .cp-create-summary-col {
    position: fixed;
    left: 0;
    right: 0;
    bottom: 0;
    z-index: 450;
  }
  .cp-create-summary-card {
    border-radius: 18px 18px 0 0;
    padding: 12px 16px calc(12px + env(safe-area-inset-bottom, 0px));
    box-shadow: 0 -8px 24px rgba(15, 36, 56, 0.14);
    gap: 10px;
  }
  .cp-mobile-summary-toggle {
    display: inline-flex;
  }
  .cp-summary-body {
    display: none;
    max-height: 45dvh;
    overflow-y: auto;
  }
  .cp-summary-body.is-mobile-open {
    display: flex;
  }
  .cp-summary-actions {
    flex-direction: row;
  }
  .cp-summary-actions .cp-btn-hero {
    min-height: 44px;
    font-size: 15px;
    padding: 8px 14px;
  }
}
</style>
