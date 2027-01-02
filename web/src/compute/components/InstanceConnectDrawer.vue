<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import type { ApiSchemas } from '@/api/client'
import CpIcon from '@/components/CpIcon.vue'
import OsIcon from '@/components/OsIcon.vue'
import DisabledActionHint from '@/shell/DisabledActionHint.vue'
import { copyToClipboard, formatUtcDateTime } from '../helpers'

const props = withDefaults(
  defineProps<{
    open: boolean
    instance: ApiSchemas['InstanceDetail'] | null
    isReadonly: boolean
    loadingAccess?: boolean
    accessDetails: ApiSchemas['InstanceAccessDetails'] | null
    revealedRdp: ApiSchemas['RevealRdpPasswordResponse'] | null
    revealBusy?: boolean
  }>(),
  {
    loadingAccess: false,
    revealBusy: false,
  },
)

const emit = defineEmits<{
  close: []
  'reveal-rdp': []
  'refresh-access': []
}>()

const drawerRef = ref<HTMLElement | null>(null)
const closeBtnRef = ref<HTMLButtonElement | null>(null)
const previousFocus = ref<HTMLElement | null>(null)
const sshCopied = ref(false)
const rdpCopied = ref(false)
const copyError = ref('')
let copyTimers: ReturnType<typeof setTimeout>[] = []

const isWindows = computed(() => {
  const plat = props.accessDetails?.platform || props.instance?.platform
  return plat === 'windows'
})

const sshCommand = computed(() => {
  if (!props.instance) return ''
  const user = props.accessDetails?.username || 'ubuntu'
  const host = props.instance.public_ipv4 || props.instance.private_ipv4 || '<instance-ip>'
  return props.accessDetails?.ssh_command || `ssh ${user}@${host}`
})

function getFocusableElements(): HTMLElement[] {
  if (!drawerRef.value) return []
  return Array.from(
    drawerRef.value.querySelectorAll<HTMLElement>(
      'button:not(:disabled), a[href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])',
    ),
  )
}

function handleKeydown(event: KeyboardEvent) {
  if (!props.open) return
  if (event.key === 'Escape') {
    event.preventDefault()
    emit('close')
    return
  }
  if (event.key === 'Tab') {
    const focusables = getFocusableElements()
    if (focusables.length === 0) return
    const first = focusables[0]
    const last = focusables[focusables.length - 1]
    if (!first || !last) return
    const active = document.activeElement as HTMLElement | null
    if (event.shiftKey) {
      if (active === first || !drawerRef.value?.contains(active)) {
        event.preventDefault()
        last.focus()
      }
    } else if (active === last || !drawerRef.value?.contains(active)) {
      event.preventDefault()
      first.focus()
    }
  }
}

async function copySsh() {
  if (!sshCommand.value) return
  copyError.value = ''
  const ok = await copyToClipboard(sshCommand.value, 'SSH 命令')
  if (ok) {
    sshCopied.value = true
    const t = setTimeout(() => {
      sshCopied.value = false
    }, 1500)
    copyTimers.push(t)
  } else {
    sshCopied.value = false
    copyError.value = '浏览器未授予剪贴板写入权限，请手动选中上方 SSH 命令复制。'
  }
}

async function copyRdpPassword() {
  const pw = props.revealedRdp?.plaintext_password
  if (!pw) return
  copyError.value = ''
  const ok = await copyToClipboard(pw, 'RDP 明文密码')
  if (ok) {
    rdpCopied.value = true
    const t = setTimeout(() => {
      rdpCopied.value = false
    }, 1500)
    copyTimers.push(t)
  } else {
    rdpCopied.value = false
    copyError.value = '浏览器未授予剪贴板写入权限，请手动选中上方 RDP 明文密码复制。'
  }
}

watch(
  () => props.open,
  async (isOpen, wasOpen) => {
    if (isOpen) {
      copyError.value = ''
      previousFocus.value =
        typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null
      if (typeof document !== 'undefined') {
        document.addEventListener('keydown', handleKeydown)
      }
      await nextTick()
      closeBtnRef.value?.focus()
    } else {
      sshCopied.value = false
      rdpCopied.value = false
      copyError.value = ''
      if (typeof document !== 'undefined') {
        document.removeEventListener('keydown', handleKeydown)
      }
      if (wasOpen) {
        previousFocus.value?.focus?.()
        previousFocus.value = null
      }
    }
  },
)

onBeforeUnmount(() => {
  for (const t of copyTimers) clearTimeout(t)
  copyTimers = []
  if (typeof document !== 'undefined') {
    document.removeEventListener('keydown', handleKeydown)
  }
})
</script>

<template>
  <div
    v-if="open && instance"
    class="cp-drawer-backdrop"
    data-testid="instance-connect-drawer-backdrop"
    @click.self="emit('close')"
  >
    <aside
      ref="drawerRef"
      class="cp-drawer-panel"
      role="dialog"
      aria-modal="true"
      aria-labelledby="cp-connect-drawer-title"
      data-testid="instance-connect-drawer"
    >
      <header class="cp-drawer-header">
        <div class="cp-drawer-title-wrap">
          <OsIcon :platform="instance.platform" :blueprint-id="instance.blueprint_id" :size="36" />
          <div>
            <h2 id="cp-connect-drawer-title" class="cp-drawer-title">
              {{ isWindows ? 'Windows RDP 连接' : 'Linux SSH 连接' }}
            </h2>
            <p class="cp-drawer-sub">
              {{ instance.alias || instance.cloud_name }} ·
              <span class="cp-num">{{ instance.public_ipv4 || instance.private_ipv4 || '暂无地址' }}</span>
            </p>
          </div>
        </div>
        <button
          ref="closeBtnRef"
          type="button"
          class="cp-drawer-close"
          aria-label="关闭连接抽屉"
          data-testid="close-connect-drawer-btn"
          @click="emit('close')"
        >
          <CpIcon name="close" :size="18" />
        </button>
      </header>

      <div class="cp-drawer-body" data-testid="panel-console">
        <DisabledActionHint
          v-if="isReadonly"
          id="console-readonly-hint"
          :disabled="true"
          reason-code="READONLY_OR_INSUFFICIENT_SCOPE"
        >
          <template #default="{ describedBy }">
            <div
              class="cp-notice-box cp-notice-warning"
              :aria-describedby="describedBy"
              data-testid="console-readonly-blocked"
            >
              只读用户（readonly）禁止访问 SSH 连接命令及 Windows RDP 凭据解密接口。
            </div>
          </template>
        </DisabledActionHint>

        <div v-else-if="loadingAccess" class="cp-form-stack" role="status" aria-label="正在加载连接信息">
          <div class="cp-skeleton-line" style="width: 45%;" />
          <div class="cp-skeleton-row" />
          <div class="cp-skeleton-line" style="width: 70%;" />
        </div>

        <template v-else-if="accessDetails">
          <div
            v-if="copyError"
            class="cp-notice-box cp-notice-warning"
            role="alert"
            data-testid="connect-copy-fallback"
          >
            {{ copyError }}
          </div>

          <!-- Linux SSH -->
          <div v-if="!isWindows" class="cp-form-stack" data-testid="linux-ssh-panel">
            <div class="cp-connect-kv">
              <div>
                <span class="cp-kv-label">SSH 用户名</span>
                <strong class="cp-mono">{{ accessDetails.username }}</strong>
              </div>
              <div>
                <span class="cp-kv-label">绑定密钥</span>
                <span>{{ instance.ssh_key_name || '未记录密钥名' }}</span>
              </div>
            </div>

            <div class="cp-field-group">
              <label>SSH 连接命令</label>
              <pre class="cp-code-box" data-testid="ssh-command-box">{{ sshCommand }}</pre>
            </div>

            <div class="cp-row-actions">
              <button
                type="button"
                class="cp-btn cp-btn-primary"
                data-testid="copy-ssh-cmd-btn"
                @click="copySsh"
              >
                <CpIcon :name="sshCopied ? 'check' : 'copy'" :size="16" />
                <span>{{ sshCopied ? '已复制命令' : '复制 SSH 命令' }}</span>
              </button>
              <button
                type="button"
                class="cp-btn"
                @click="emit('refresh-access')"
              >
                <CpIcon name="refresh" :size="16" />
                <span>刷新连接信息</span>
              </button>
            </div>

            <div class="cp-notice-box">
              提示：首次连接前请确认防火墙模板已放行 TCP 22 端口，且使用创建时保存的私钥文件。
            </div>
          </div>

          <!-- Windows RDP -->
          <div v-else class="cp-form-stack" data-testid="windows-rdp-panel">
            <div class="cp-notice-box cp-notice-primary">
              <div>
                RDP 地址：<code class="cp-num">{{ accessDetails.rdp_host || instance.public_ipv4 || '—' }}:{{ accessDetails.rdp_port || 3389 }}</code>
              </div>
              <div style="margin-top: 4px;">
                用户名：<strong>{{ accessDetails.username }}</strong> · 密码状态：<strong>{{ accessDetails.password_status || 'unknown' }}</strong>
              </div>
            </div>

            <div v-if="accessDetails.encrypted_password_data" class="cp-field-group">
              <label>加密 passwordData（仅密文传输）</label>
              <pre class="cp-code-box">{{ accessDetails.encrypted_password_data }}</pre>
            </div>

            <div v-if="accessDetails.decrypt_instructions" class="cp-notice-box">
              <strong>本地解密指引：</strong> {{ accessDetails.decrypt_instructions }}
            </div>

            <div class="cp-row-actions">
              <button
                type="button"
                class="cp-btn cp-btn-primary"
                :disabled="revealBusy"
                data-testid="reveal-rdp-btn"
                @click="emit('reveal-rdp')"
              >
                <CpIcon name="lock" :size="16" />
                <span>{{ revealBusy ? '解密核验中…' : '受控获取明文 RDP 密码（需重认证 + 确认令牌）' }}</span>
              </button>
            </div>

            <div
              v-if="revealedRdp"
              class="cp-notice-box cp-notice-warning"
              data-testid="revealed-rdp-box"
            >
              <div class="cp-rdp-revealed-head">
                <strong>一次性明文 RDP 密码（关闭抽屉后立即清除，不写入日志）</strong>
                <button
                  type="button"
                  class="cp-btn cp-btn-sm"
                  data-testid="copy-rdp-pw-btn"
                  @click="copyRdpPassword"
                >
                  <CpIcon :name="rdpCopied ? 'check' : 'copy'" :size="14" />
                  <span>{{ rdpCopied ? '已复制' : '复制密码' }}</span>
                </button>
              </div>
              <pre class="cp-code-box" style="margin-top: 8px;">{{ revealedRdp.plaintext_password }}</pre>
              <div class="cp-field-help" style="margin-top: 6px;">
                获取时间：{{ formatUtcDateTime(revealedRdp.retrieved_at) }} · 实例代次：{{ revealedRdp.instance_generation }}
              </div>
            </div>
          </div>
        </template>

        <div v-else class="cp-notice-box">
          <p style="margin: 0 0 10px;">暂未获取到该实例的连接详情（可能处于已停机或未纳管状态）。</p>
          <button type="button" class="cp-btn cp-btn-sm" @click="emit('refresh-access')">
            重新获取连接信息
          </button>
        </div>
      </div>

      <footer class="cp-drawer-footer">
        <button type="button" class="cp-btn" @click="emit('close')">
          关闭
        </button>
      </footer>
    </aside>
  </div>
</template>

<style scoped>
.cp-drawer-backdrop {
  position: fixed;
  inset: 0;
  z-index: 950;
  background: var(--cp-backdrop, rgba(12, 31, 44, 0.36));
  display: flex;
  justify-content: flex-end;
}

.cp-drawer-panel {
  width: min(520px, 100vw);
  height: 100dvh;
  background: var(--cp-surface, #ffffff);
  border-left: 1px solid var(--cp-border, #e3eaf0);
  box-shadow: var(--cp-shadow-lg, 0 20px 56px rgba(15, 36, 56, 0.18));
  display: flex;
  flex-direction: column;
  animation: cp-drawer-slide 220ms var(--cp-ease-enter, cubic-bezier(0.2, 0, 0, 1));
}

@keyframes cp-drawer-slide {
  from {
    transform: translateX(24px);
    opacity: 0;
  }
  to {
    transform: translateX(0);
    opacity: 1;
  }
}

@media (prefers-reduced-motion: reduce) {
  .cp-drawer-panel {
    animation: none;
  }
}

.cp-drawer-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 20px 24px;
  border-bottom: 1px solid var(--cp-border, #e3eaf0);
  flex-shrink: 0;
}

.cp-drawer-title-wrap {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.cp-drawer-title {
  margin: 0;
  font-size: 20px;
  line-height: 28px;
  font-weight: 700;
  color: var(--cp-text, #080b0d);
}

.cp-drawer-sub {
  margin: 2px 0 0;
  font-size: 13px;
  color: var(--cp-text-muted, #526176);
}

.cp-drawer-close {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 36px;
  height: 36px;
  border-radius: 10px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--cp-text-muted, #526176);
  cursor: pointer;
  flex-shrink: 0;
}

.cp-drawer-close:hover {
  background: var(--cp-surface-muted, #f4f6f9);
  color: var(--cp-text, #080b0d);
}

.cp-drawer-body {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  padding: 24px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.cp-connect-kv {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  padding: 14px 16px;
  border-radius: 12px;
  background: var(--cp-surface-muted, #f4f6f9);
}

.cp-kv-label {
  display: block;
  font-size: 12px;
  color: var(--cp-text-muted, #526176);
  margin-bottom: 2px;
}

.cp-rdp-revealed-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}

.cp-drawer-footer {
  padding: 16px 24px calc(16px + env(safe-area-inset-bottom, 0px));
  border-top: 1px solid var(--cp-border, #e3eaf0);
  display: flex;
  justify-content: flex-end;
  gap: 10px;
  flex-shrink: 0;
}

@media (max-width: 767px) {
  .cp-drawer-header {
    padding: 16px 18px;
  }
  .cp-drawer-body {
    padding: 18px;
  }
  .cp-drawer-close {
    min-width: 44px;
    min-height: 44px;
  }
  .cp-connect-kv {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
