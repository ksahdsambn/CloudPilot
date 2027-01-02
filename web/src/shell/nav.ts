import type { UserRole } from '@/api/client'
import type { CpIconName } from '@/components/CpIcon.vue'

export type NavGroup = 'standalone' | 'cloud' | 'ops' | 'admin' | 'bottom'

export interface NavChildItem {
  label: string
  to: string
  roles?: readonly UserRole[]
}

export interface NavSection {
  id: string
  label: string
  sidebarLabel?: string
  shortLabel: string
  to: string
  group?: NavGroup
  icon?: CpIconName
  roles?: readonly UserRole[]
  children?: readonly NavChildItem[]
}

export const ALL_ROLES: readonly UserRole[] = ['super_admin', 'member', 'readonly']
export const ADMIN_ONLY: readonly UserRole[] = ['super_admin']
export const WRITE_ROLES: readonly UserRole[] = ['super_admin', 'member']

export const ROLE_LABELS: Record<UserRole, string> = {
  super_admin: '超级管理员',
  member: '普通用户',
  readonly: '只读用户',
}

export const NAV_GROUP_LABELS: Record<NavGroup, string> = {
  standalone: '',
  cloud: '云资源',
  ops: '运维',
  admin: '管理',
  bottom: '',
}

/**
 * 11 大导航分区定义。
 * 注意：前端基于 Role 的菜单过滤仅用于改善 UX，不可作为授权边界；
 * 全部写操作与跨用户访问均由 Rust 后端与 PostgreSQL RLS 强制鉴权。
 */
export const NAV_SECTIONS: readonly NavSection[] = [
  {
    id: 'overview',
    label: '总览',
    shortLabel: '览',
    to: '/overview',
    group: 'standalone',
    icon: 'overview',
    roles: ALL_ROLES,
    children: [
      { label: '总览仪表盘', to: '/overview', roles: ALL_ROLES },
      { label: '全局搜索', to: '/search', roles: ALL_ROLES },
    ],
  },
  {
    id: 'accounts',
    label: '云账号',
    shortLabel: '云',
    to: '/accounts',
    group: 'cloud',
    icon: 'accounts',
    roles: ALL_ROLES,
    children: [
      { label: '云账号列表', to: '/accounts', roles: ALL_ROLES },
      { label: '未分配资源认领', to: '/accounts/unassigned', roles: ADMIN_ONLY },
    ],
  },
  {
    id: 'compute',
    label: '服务器',
    shortLabel: '机',
    to: '/instances',
    group: 'cloud',
    icon: 'instances',
    roles: ALL_ROLES,
    children: [
      { label: '服务器列表', to: '/instances', roles: ALL_ROLES },
      { label: '创建服务器', to: '/instances/create', roles: WRITE_ROLES },
      { label: '启动模板库', to: '/templates', roles: ALL_ROLES },
      { label: 'SSH 密钥', to: '/ssh-keys', roles: ALL_ROLES },
      { label: '防火墙模板', to: '/firewalls', roles: ALL_ROLES },
      { label: '快照与策略', to: '/snapshots', roles: ALL_ROLES },
      { label: '静态 IPv4', to: '/static-ips', roles: ALL_ROLES },
      { label: '关联磁盘', to: '/disks', roles: ALL_ROLES },
    ],
  },
  {
    id: 'dns',
    label: 'DNS 管理',
    shortLabel: '域',
    to: '/dns/bindings',
    group: 'cloud',
    icon: 'dns',
    roles: ALL_ROLES,
    children: [
      { label: 'DNS 服务商', to: '/dns/providers', roles: WRITE_ROLES },
      { label: '授权域名', to: '/dns/zones', roles: ALL_ROLES },
      { label: 'DDNS 绑定', to: '/dns/bindings', roles: ALL_ROLES },
    ],
  },
  {
    id: 'traffic',
    label: '流量管理',
    shortLabel: '流',
    to: '/traffic',
    group: 'ops',
    icon: 'traffic',
    roles: ALL_ROLES,
    children: [
      { label: '流量总览与图表', to: '/traffic', roles: ALL_ROLES },
      { label: '共享流量池', to: '/traffic/pools', roles: ADMIN_ONLY },
      { label: '多级流量策略', to: '/traffic/rules', roles: ALL_ROLES },
      { label: '熔断锁管理', to: '/traffic/breakers', roles: ALL_ROLES },
      { label: '待销毁倒计时', to: '/traffic/countdowns', roles: ALL_ROLES },
    ],
  },
  {
    id: 'automation',
    label: '自动化',
    shortLabel: '动',
    to: '/automation/schedules',
    group: 'ops',
    icon: 'automation',
    roles: ALL_ROLES,
    children: [
      { label: '定时与到期策略', to: '/automation/schedules', roles: ALL_ROLES },
      { label: '自动快照策略', to: '/automation/snapshot-policies', roles: ALL_ROLES },
      { label: '自动换 IP 策略', to: '/automation/ip-rotation', roles: ALL_ROLES },
      { label: '人工停机与维护锁', to: '/automation/locks', roles: ALL_ROLES },
      { label: '持久化任务队列', to: '/automation/jobs', roles: ALL_ROLES },
    ],
  },
  {
    id: 'notifications',
    label: '通知中心',
    shortLabel: '通',
    to: '/notifications/channels',
    group: 'ops',
    icon: 'notifications',
    roles: ALL_ROLES,
    children: [
      { label: '通知渠道', to: '/notifications/channels', roles: ALL_ROLES },
      { label: '订阅与免打扰', to: '/notifications/rules', roles: ALL_ROLES },
      { label: '每日摘要', to: '/notifications/digest', roles: ALL_ROLES },
      { label: '投递历史', to: '/notifications/history', roles: ALL_ROLES },
    ],
  },
  {
    id: 'cost',
    label: '费用中心',
    shortLabel: '费',
    to: '/cost',
    group: 'admin',
    icon: 'cost',
    roles: ALL_ROLES,
    children: [
      { label: '成本总览', to: '/cost', roles: ALL_ROLES },
      { label: 'AWS Credits', to: '/cost/credits', roles: ALL_ROLES },
      { label: '预算与告警', to: '/cost/budgets', roles: ALL_ROLES },
    ],
  },
  {
    id: 'users',
    label: '用户管理',
    shortLabel: '户',
    to: '/users',
    group: 'admin',
    icon: 'users',
    roles: ADMIN_ONLY,
    children: [
      { label: '用户列表', to: '/users', roles: ADMIN_ONLY },
      { label: '邀请管理', to: '/users/invitations', roles: ADMIN_ONLY },
      { label: '所有权转移', to: '/users/transfers', roles: ADMIN_ONLY },
    ],
  },
  {
    id: 'logs',
    label: '日志中心',
    shortLabel: '志',
    to: '/logs/audit',
    group: 'admin',
    icon: 'logs',
    roles: ALL_ROLES,
    children: [
      { label: '操作审计日志', to: '/logs/audit', roles: ALL_ROLES },
      { label: '云 API 调用日志', to: '/logs/cloud-api', roles: ADMIN_ONLY },
      { label: '登录与安全日志', to: '/logs/logins', roles: ALL_ROLES },
      { label: '系统组件日志', to: '/logs/system', roles: ADMIN_ONLY },
    ],
  },
  {
    id: 'settings',
    label: '系统与个人设置',
    sidebarLabel: '系统设置',
    shortLabel: '设',
    to: '/settings',
    group: 'bottom',
    icon: 'settings',
    roles: ALL_ROLES,
    children: [
      { label: '个人资料与偏好', to: '/settings', roles: ALL_ROLES },
      { label: '我的配额与用量', to: '/settings/quotas', roles: ALL_ROLES },
      { label: '多因素认证与设备', to: '/settings/security', roles: ALL_ROLES },
      { label: 'API 令牌管理', to: '/settings/tokens', roles: ALL_ROLES },
      { label: '加密备份与恢复', to: '/settings/backups', roles: ADMIN_ONLY },
      { label: '系统信息与健康', to: '/settings/system', roles: ALL_ROLES },
    ],
  },
]

export function isRoleAllowed(
  role: UserRole | null | undefined,
  allowedRoles?: readonly UserRole[],
): boolean {
  if (!allowedRoles || allowedRoles.length === 0) {
    return true
  }
  if (!role) {
    return false
  }
  return allowedRoles.includes(role)
}

export function filterNavSections(role: UserRole | null | undefined): NavSection[] {
  return NAV_SECTIONS.filter((sec) => isRoleAllowed(role, sec.roles)).map((sec) => ({
    ...sec,
    children: sec.children?.filter((child) => isRoleAllowed(role, child.roles)),
  }))
}
