import { onBeforeUnmount, ref } from 'vue'
import { ApiError, type ApiSchemas } from '@/api/client'
import { announceStatus } from '@/shell/authStore'

export type UserRole = ApiSchemas['UserRole']
export type FixedPointMoney = ApiSchemas['FixedPointMoney']
export type PermissionCategory = ApiSchemas['PermissionCheckItem']['category']
export type PermissionCheckStatus = ApiSchemas['PermissionCheckStatus']

export const COMMON_TIMEZONES: readonly string[] = [
  'Asia/Shanghai',
  'UTC',
  'Asia/Tokyo',
  'Asia/Singapore',
  'America/New_York',
  'America/Los_Angeles',
  'Europe/London',
  'Europe/Berlin',
]

export const COMMON_LIGHTSAIL_REGIONS: readonly { id: string; name: string }[] = [
  { id: 'us-east-1', name: '美国东部（弗吉尼亚）' },
  { id: 'us-east-2', name: '美国东部（俄亥俄）' },
  { id: 'us-west-2', name: '美国西部（俄勒冈）' },
  { id: 'ap-southeast-1', name: '亚太（新加坡）' },
  { id: 'ap-northeast-1', name: '亚太（东京）' },
  { id: 'ap-northeast-2', name: '亚太（首尔）' },
  { id: 'eu-west-1', name: '欧洲（爱尔兰）' },
  { id: 'eu-central-1', name: '欧洲（法兰克福）' },
]

export const ROLE_META: Record<UserRole, { label: string; badgeClass: string; desc: string }> = {
  super_admin: {
    label: '超级管理员',
    badgeClass: 'cp-badge cp-badge-primary',
    desc: '管理全局云账号、凭据、用户配额、所有权转移与系统安全策略',
  },
  member: {
    label: '普通用户',
    badgeClass: 'cp-badge cp-badge-success',
    desc: '在授权账号与配额范围内创建并操作本人名下实例与关联资源',
  },
  readonly: {
    label: '只读用户',
    badgeClass: 'cp-badge',
    desc: '仅可查看本人名下资源、配额与日志，禁止一切创建与变更操作',
  },
}

export const PERMISSION_CATEGORY_META: Record<
  PermissionCategory,
  { order: number; label: string; description: string }
> = {
  discovery: {
    order: 1,
    label: '1. 资源发现 (Discovery)',
    description: 'GetCallerIdentity 与区域/实例/静态 IP/磁盘/快照枚举',
  },
  monitoring: {
    order: 2,
    label: '2. 监控采集 (Monitoring)',
    description: 'GetInstanceMetricData / 流量与指标采集',
  },
  create: {
    order: 3,
    label: '3. 创建资源 (Create)',
    description: 'CreateInstances / CreateDisks / AllocateStaticIp',
  },
  lifecycle: {
    order: 4,
    label: '4. 启停与生命周期 (Lifecycle)',
    description: 'StartInstance / StopInstance / RebootInstance',
  },
  delete: {
    order: 5,
    label: '5. 删除与销毁 (Delete)',
    description: 'DeleteInstance / ReleaseStaticIp / DeleteDisk',
  },
  network: {
    order: 6,
    label: '6. 网络与防火墙 (Network)',
    description: 'PutInstancePublicPorts / AttachStaticIp / DetachStaticIp',
  },
  dns: {
    order: 7,
    label: '7. DNS 解析 (DNS)',
    description: 'Lightsail DNS 或外部受管区域记录读写校验',
  },
  billing: {
    order: 8,
    label: '8. 账单与费用 (Billing)',
    description: 'Cost Explorer / Budgets / Credits 只读查询',
  },
  auto_destroy_scoped: {
    order: 9,
    label: '9. 受限自动销毁 (Auto-Destroy Scoped)',
    description: '受管标签/ARN 范围限制的资源自动销毁核验',
  },
}

export const DEFAULT_IAM_POLICY_TEMPLATES = {
  readonly_json: JSON.stringify(
    {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'CloudPilotReadOnlyDiscovery',
          Effect: 'Allow',
          Action: [
            'sts:GetCallerIdentity',
            'lightsail:GetRegions',
            'lightsail:GetBundles',
            'lightsail:GetBlueprints',
            'lightsail:GetInstances',
            'lightsail:GetInstance',
            'lightsail:GetInstanceMetricData',
            'lightsail:GetStaticIps',
            'lightsail:GetDisks',
            'lightsail:GetDiskSnapshots',
            'lightsail:GetInstanceSnapshots',
            'servicequotas:GetServiceQuota',
          ],
          Resource: '*',
        },
      ],
    },
    null,
    2,
  ),
  operator_json: JSON.stringify(
    {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'CloudPilotCreateManagedInstances',
          Effect: 'Allow',
          Action: [
            'lightsail:CreateInstances',
            'lightsail:CreateInstancesFromSnapshot',
            'lightsail:AllocateStaticIp',
            'lightsail:AttachStaticIp',
            'lightsail:DetachStaticIp',
            'lightsail:TagResource',
          ],
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:RequestTag/ManagedBy': 'CloudPilot',
            },
          },
        },
        {
          Sid: 'CloudPilotOperateManagedInstances',
          Effect: 'Allow',
          Action: [
            'lightsail:StartInstance',
            'lightsail:StopInstance',
            'lightsail:RebootInstance',
            'lightsail:PutInstancePublicPorts',
            'lightsail:OpenInstancePublicPorts',
            'lightsail:CloseInstancePublicPorts',
            'lightsail:CreateInstanceSnapshot',
            'lightsail:GetInstanceAccessDetails',
          ],
          Resource: 'arn:aws:lightsail:*:*:Instance/*',
          Condition: {
            StringEquals: {
              'aws:ResourceTag/ManagedBy': 'CloudPilot',
            },
          },
        },
      ],
    },
    null,
    2,
  ),
  destroy_scoped_json: JSON.stringify(
    {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'CloudPilotScopedDestroyOnlyManaged',
          Effect: 'Allow',
          Action: [
            'lightsail:DeleteInstance',
            'lightsail:DeleteInstanceSnapshot',
            'lightsail:ReleaseStaticIp',
            'lightsail:DeleteDisk',
          ],
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:ResourceTag/ManagedBy': 'CloudPilot',
            },
          },
        },
      ],
    },
    null,
    2,
  ),
  trust_policy_json: JSON.stringify(
    {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'CloudPilotAssumeRoleWithExternalId',
          Effect: 'Allow',
          Principal: {
            AWS: 'arn:aws:iam::<PANEL_WORKLOAD_ACCOUNT_ID>:role/cloudpilot-controller',
          },
          Action: 'sts:AssumeRole',
          Condition: {
            StringEquals: {
              'sts:ExternalId': '<YOUR_EXTERNAL_ID>',
            },
          },
        },
      ],
    },
    null,
    2,
  ),
}

export interface IamActionReferenceRow {
  action: string
  apiName: string
  resourceType: string
  iamPermission: string
  denyBehavior: string
}

export const IAM_ACTION_REFERENCE_TABLE: readonly IamActionReferenceRow[] = [
  {
    action: '身份验证与账号核验',
    apiName: 'sts:GetCallerIdentity',
    resourceType: 'AWS Account',
    iamPermission: 'sts:GetCallerIdentity',
    denyBehavior: '拒绝保存或轮换凭据，不修改现有账号状态',
  },
  {
    action: '区域与实例发现同步',
    apiName: 'lightsail:GetRegions / GetInstances',
    resourceType: 'Instance / Region',
    iamPermission: 'lightsail:GetRegions, lightsail:GetInstances',
    denyBehavior: '标记区域同步失败并保留旧快照，不触发清账删机',
  },
  {
    action: '实例创建与打标',
    apiName: 'lightsail:CreateInstances',
    resourceType: 'Instance',
    iamPermission: 'lightsail:CreateInstances + lightsail:TagResource',
    denyBehavior: '拒绝创建并回滚本地配额预留，保留 AWS Request ID',
  },
  {
    action: '开关机与动态换 IP',
    apiName: 'lightsail:StartInstance / StopInstance / RebootInstance',
    resourceType: 'Instance (ManagedBy=CloudPilot)',
    iamPermission: 'lightsail:StartInstance, StopInstance, RebootInstance',
    denyBehavior: '任务标记 failed 并写入审计，维持原实例监控状态',
  },
  {
    action: '受限自动销毁',
    apiName: 'lightsail:DeleteInstance',
    resourceType: 'Instance (ManagedBy=CloudPilot)',
    iamPermission: 'lightsail:DeleteInstance (带 aws:ResourceTag/ManagedBy 条件)',
    denyBehavior: '禁用自动销毁策略，展示缺失条件与受控人工介入指引',
  },
  {
    action: '费用与 Credits 查询',
    apiName: 'ce:GetCostAndUsage / budgets:ViewBudget',
    resourceType: 'Billing / CostExplorer',
    iamPermission: 'ce:GetCostAndUsage, budgets:ViewBudget',
    denyBehavior: '费用卡片显示 permission_denied 状态，禁止以 0 填充',
  },
]

function sortJsonKeys(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => sortJsonKeys(item))
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(record).sort()) {
      const v = record[key]
      if (v !== undefined) {
        out[key] = sortJsonKeys(v)
      }
    }
    return out
  }
  return value
}

export function canonicalizeParams(params: unknown): string {
  return JSON.stringify(sortJsonKeys(params ?? {}))
}

export async function canonicalParamsDigest(params: unknown): Promise<string> {
  const canonical = canonicalizeParams(params)
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const encoded = new TextEncoder().encode(canonical)
    const digest = await globalThis.crypto.subtle.digest('SHA-256', encoded)
    const hex = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
    return `sha256:${hex}`
  }
  // Deterministic non-crypto fallback only when WebCrypto subtle is absent in test environment
  let h1 = 0x811c9dc5
  let h2 = 0x811c9dc5
  for (let i = 0; i < canonical.length; i++) {
    const ch = canonical.charCodeAt(i)
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0
    h2 = Math.imul(h2 ^ (ch + i), 0x01000193) >>> 0
  }
  return `sha256:${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`.padEnd(71, '0')
}

export function formatMoney(money?: FixedPointMoney | null): string {
  if (!money) return '未设置'
  const scale = Number.isFinite(money.scale) ? money.scale : 6
  const factor = 10 ** scale
  const num = money.amount_minor / factor
  return `${money.currency} ${num.toFixed(2)}`
}

export function moneyToDecimalString(money?: FixedPointMoney | null): string {
  if (!money) return ''
  const scale = Number.isFinite(money.scale) ? money.scale : 6
  const factor = 10 ** scale
  return (money.amount_minor / factor).toFixed(2)
}

export function parseDecimalToMoney(
  input: string,
  currency = 'USD',
  scale = 6,
): FixedPointMoney | undefined {
  const trimmed = input.trim()
  if (!trimmed) return undefined
  const num = Number(trimmed)
  if (!Number.isFinite(num) || num < 0) return undefined
  return {
    amount_minor: Math.round(num * 10 ** scale),
    scale,
    currency: (currency || 'USD').trim().toUpperCase(),
  }
}

export function formatBytes(bytes?: number | null): string {
  if (bytes === null || bytes === undefined) return '无限制'
  if (bytes === 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let idx = 0
  let val = bytes
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(1) : val.toFixed(2)} ${units[idx] ?? 'B'}`
}

export function bytesToGibInput(bytes?: number | null): string {
  if (bytes === null || bytes === undefined) return ''
  return String(Math.round((bytes / (1024 ** 3)) * 100) / 100)
}

export function gibInputToBytes(gibStr: string): number | null {
  const trimmed = gibStr.trim()
  if (!trimmed) return null
  const num = Number(trimmed)
  if (!Number.isFinite(num) || num < 0) return null
  return Math.round(num * (1024 ** 3))
}

export function formatUtcDateTime(iso?: string | null): string {
  if (!iso) return '—'
  const ms = Date.parse(iso)
  if (!Number.isFinite(ms)) return iso
  const d = new Date(ms)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`
}

export function toDatetimeLocalValue(iso?: string | null): string {
  if (!iso) return ''
  const ms = Date.parse(iso)
  if (!Number.isFinite(ms)) return ''
  const d = new Date(ms)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`
}

export function fromDatetimeLocalValue(val: string): string | null {
  const trimmed = val.trim()
  if (!trimmed) return null
  const ms = Date.parse(trimmed.endsWith('Z') ? trimmed : `${trimmed}:00Z`)
  if (!Number.isFinite(ms)) return null
  return new Date(ms).toISOString()
}

export interface PasswordValidationResult {
  valid: boolean
  score: number
  label: string
  errors: string[]
}

export function validatePasswordStrength(password: string): PasswordValidationResult {
  const errors: string[] = []
  if (password.length < 12) {
    errors.push('密码长度至少需要 12 个字符')
  }
  const hasLower = /[a-z]/.test(password)
  const hasUpper = /[A-Z]/.test(password)
  const hasDigit = /\d/.test(password)
  const hasSymbol = /[^A-Za-z0-9]/.test(password)
  const categories = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length
  if (categories < 3) {
    errors.push('需包含大写字母、小写字母、数字、符号中的至少 3 类')
  }
  const score = Math.min(4, (password.length >= 12 ? 1 : 0) + (password.length >= 16 ? 1 : 0) + Math.max(0, categories - 1))
  const label = score >= 4 ? '强' : score >= 3 ? '良' : score >= 2 ? '中' : '弱'
  return { valid: errors.length === 0, score, label, errors }
}

export function useRateLimitCooldown() {
  const secondsLeft = ref(0)
  let timer: ReturnType<typeof setInterval> | null = null

  function clearCooldown() {
    if (timer) {
      clearInterval(timer)
      timer = null
    }
    secondsLeft.value = 0
  }

  function startCooldown(seconds: number) {
    clearCooldown()
    const clean = Math.max(0, Math.ceil(seconds))
    if (clean <= 0) return
    secondsLeft.value = clean
    announceStatus(`请求过于频繁（429），请在 ${clean} 秒后重试`, 'assertive')
    timer = setInterval(() => {
      if (secondsLeft.value <= 1) {
        clearCooldown()
      } else {
        secondsLeft.value -= 1
      }
    }, 1000)
  }

  function captureRateLimitError(err: unknown): boolean {
    if (err instanceof ApiError && err.status === 429) {
      startCooldown(err.retryAfterSeconds ?? 30)
      return true
    }
    return false
  }

  onBeforeUnmount(() => {
    clearCooldown()
  })

  return {
    secondsLeft,
    startCooldown,
    clearCooldown,
    captureRateLimitError,
  }
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      announceStatus('已复制到剪贴板', 'polite')
      return true
    }
  } catch {
    // Fallback below
  }
  return false
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    Boolean(navigator.credentials) &&
    typeof navigator.credentials.create === 'function' &&
    typeof navigator.credentials.get === 'function'
  )
}

function base64UrlToUint8Array(b64url: string): Uint8Array {
  const pad = '='.repeat((4 - (b64url.length % 4)) % 4)
  const b64 = (b64url + pad).replace(/-/g, '+').replace(/_/g, '/')
  const raw = atob(b64)
  const arr = new Uint8Array(raw.length)
  for (let i = 0; i < raw.length; i++) {
    arr[i] = raw.charCodeAt(i)
  }
  return arr
}

function bufferToBase64Url(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
  let binary = ''
  for (const b of bytes) {
    binary += String.fromCharCode(b)
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function stripNullFields(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(stripNullFields)
  }
  if (value && typeof value === 'object' && !(value instanceof Uint8Array) && !(value instanceof ArrayBuffer)) {
    const out: Record<string, unknown> = {}
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (val !== null && val !== undefined) {
        out[key] = stripNullFields(val)
      }
    }
    return out
  }
  return value
}

function unwrapPublicKeyOptions(publicKeyOptions: Record<string, unknown>): Record<string, unknown> {
  const cloned = structuredClone(publicKeyOptions) as Record<string, unknown>
  const nested = cloned.publicKey
  const raw =
    nested && typeof nested === 'object' && !Array.isArray(nested)
      ? (nested as Record<string, unknown>)
      : cloned
  return stripNullFields(raw) as Record<string, unknown>
}

export async function runPasskeyRegistration(
  publicKeyOptions: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  if (!isWebAuthnSupported()) {
    throw new Error('当前浏览器或环境不支持 WebAuthn Passkey')
  }
  const opts = unwrapPublicKeyOptions(publicKeyOptions)
  if (typeof opts.challenge === 'string') {
    opts.challenge = base64UrlToUint8Array(opts.challenge)
  }
  const userObj = opts.user as Record<string, unknown> | undefined
  if (userObj && typeof userObj.id === 'string') {
    userObj.id = base64UrlToUint8Array(userObj.id)
  }
  if (Array.isArray(opts.excludeCredentials)) {
    opts.excludeCredentials = opts.excludeCredentials.map((c: Record<string, unknown>) => ({
      ...c,
      id: typeof c.id === 'string' ? base64UrlToUint8Array(c.id) : c.id,
    }))
  }
  const cred = (await navigator.credentials.create({
    publicKey: opts as unknown as PublicKeyCredentialCreationOptions,
  })) as PublicKeyCredential | null
  if (!cred) {
    throw new Error('用户取消了 Passkey 创建')
  }
  const resp = cred.response as AuthenticatorAttestationResponse & {
    getTransports?: () => string[]
  }
  const transports = typeof resp.getTransports === 'function' ? resp.getTransports() : undefined
  return {
    id: cred.id,
    rawId: bufferToBase64Url(cred.rawId),
    type: cred.type,
    extensions: typeof cred.getClientExtensionResults === 'function' ? cred.getClientExtensionResults() : {},
    response: {
      clientDataJSON: bufferToBase64Url(resp.clientDataJSON),
      attestationObject: bufferToBase64Url(resp.attestationObject),
      ...(Array.isArray(transports) && transports.length > 0 ? { transports } : {}),
    },
  }
}

export async function runPasskeyAssertion(
  publicKeyOptions: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  if (!isWebAuthnSupported()) {
    throw new Error('当前浏览器或环境不支持 WebAuthn Passkey')
  }
  const opts = unwrapPublicKeyOptions(publicKeyOptions)
  if (typeof opts.challenge === 'string') {
    opts.challenge = base64UrlToUint8Array(opts.challenge)
  }
  if (Array.isArray(opts.allowCredentials)) {
    opts.allowCredentials = opts.allowCredentials.map((c: Record<string, unknown>) => ({
      ...c,
      id: typeof c.id === 'string' ? base64UrlToUint8Array(c.id) : c.id,
    }))
  }
  const cred = (await navigator.credentials.get({
    publicKey: opts as unknown as PublicKeyCredentialRequestOptions,
  })) as PublicKeyCredential | null
  if (!cred) {
    throw new Error('用户取消了 Passkey 验证')
  }
  const resp = cred.response as AuthenticatorAssertionResponse
  return {
    id: cred.id,
    rawId: bufferToBase64Url(cred.rawId),
    type: cred.type,
    extensions: typeof cred.getClientExtensionResults === 'function' ? cred.getClientExtensionResults() : {},
    response: {
      clientDataJSON: bufferToBase64Url(resp.clientDataJSON),
      authenticatorData: bufferToBase64Url(resp.authenticatorData),
      signature: bufferToBase64Url(resp.signature),
      ...(resp.userHandle ? { userHandle: bufferToBase64Url(resp.userHandle) } : {}),
    },
  }
}

export function canonicalCredentialDigestValue(c: {
  kind: string
  label?: string | null
  access_key_id?: string | null
  secret_access_key?: string | null
  role_arn?: string | null
  source_credential_id?: string | null
  external_id?: string | null
  session_name?: string | null
  session_duration_seconds?: number | null
}): Record<string, unknown> {
  return {
    kind: c.kind,
    label: c.label ?? '',
    access_key_id: c.access_key_id ?? '',
    role_arn: c.role_arn ?? '',
    source_credential_id: c.source_credential_id ?? '',
    session_name: c.session_name ?? '',
    session_duration_seconds: c.session_duration_seconds ?? 3600,
    has_secret: c.secret_access_key !== undefined && c.secret_access_key !== null,
    has_external_id: c.external_id !== undefined && c.external_id !== null,
  }
}

export function defaultGrantActionsForCanCreate(canCreate: boolean): string[] {
  const all = [
    'create',
    'start',
    'stop',
    'reboot',
    'rotate_ip',
    'snapshot',
    'firewall',
    'static_ip',
    'dns',
    'destroy',
  ]
  return canCreate ? all : all.filter((a) => a !== 'create')
}

export function normalizeTotpInput(raw: string): string {
  const digits = raw.replace(/[\s-]+/g, '')
  return digits.slice(0, 6)
}

export function normalizeRecoveryCodeInput(raw: string): string {
  return raw.replace(/[\r\n\t]+/g, '').trim()
}

export function isSafeInternalRedirect(raw: unknown, fallback = '/overview'): string {
  if (typeof raw !== 'string') return fallback
  const trimmed = raw.trim()
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
    return fallback
  }
  const pathOnly = trimmed.split('?')[0]?.split('#')[0] || ''
  if (['/login', '/bootstrap', '/invite/accept', '/password-reset'].includes(pathOnly)) {
    return fallback
  }
  return trimmed
}
