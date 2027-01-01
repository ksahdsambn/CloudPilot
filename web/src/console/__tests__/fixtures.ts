import type { ApiSchemas, UserProfile } from '@/api/client'

export const adminUser: UserProfile = {
  id: 'usr_admin_1',
  username: 'rootadmin',
  email: 'admin@example.com',
  display_name: '超级管理员',
  role: 'super_admin',
  disabled: false,
  totp_enabled: true,
  passkey_count: 1,
  timezone: 'Asia/Shanghai',
  locale: 'zh-CN',
  reauthenticated_until: new Date(Date.now() + 240_000).toISOString(),
  created_at: '2026-12-01T00:00:00Z',
}

export const memberUser: UserProfile = {
  id: 'usr_member_1',
  username: 'alice',
  email: 'alice@example.com',
  display_name: '普通用户 Alice',
  role: 'member',
  disabled: false,
  totp_enabled: true,
  passkey_count: 0,
  timezone: 'Asia/Shanghai',
  locale: 'zh-CN',
  reauthenticated_until: new Date(Date.now() + 240_000).toISOString(),
  created_at: '2026-12-05T00:00:00Z',
}

export const readonlyUser: UserProfile = {
  id: 'usr_readonly_1',
  username: 'bob_ro',
  email: 'bob@example.com',
  display_name: '只读用户 Bob',
  role: 'readonly',
  disabled: false,
  totp_enabled: false,
  passkey_count: 0,
  timezone: 'UTC',
  locale: 'zh-CN',
  reauthenticated_until: null,
  created_at: '2026-12-10T00:00:00Z',
}

export const sampleOverviewResponse: ApiSchemas['OverviewResponse'] = {
  scope: 'global',
  instance_counts: {
    total: 6,
    running: 4,
    stopped: 1,
    locked: 1,
    pending_destruction: 1,
  },
  traffic_summary: {
    total_used_bytes: 536870912000,
    total_quota_bytes: 1073741824000,
    trend: [
      { label: '12-29', bytes: 120000000000 },
      { label: '12-30', bytes: 180000000000 },
      { label: '12-31', bytes: 236870912000 },
    ],
  },
  cost_summary: {
    period: 'current_month',
    availability: 'available',
    availability_note: null,
    currency_summaries: [
      {
        currency: 'USD',
        current_month_spend: { amount_minor: 25_500_000, scale: 6, currency: 'USD' },
        last_month_spend: { amount_minor: 18_000_000, scale: 6, currency: 'USD' },
        lightsail_spend: { amount_minor: 20_000_000, scale: 6, currency: 'USD' },
        forecast_spend: { amount_minor: 31_000_000, scale: 6, currency: 'USD' },
        allocated_spend: { amount_minor: 10_000_000, scale: 6, currency: 'USD' },
        scope_note: '含 Lightsail 与关联数据传出费用',
      },
    ],
    daily_trend: [
      { date: '2026-12-30', amount: { amount_minor: 1_200_000, scale: 6, currency: 'USD' } },
      { date: '2026-12-31', amount: { amount_minor: 1_350_000, scale: 6, currency: 'USD' } },
    ],
    updated_at: '2026-12-31T12:00:00Z',
    estimated_query_cost_notice: '手动刷新将调用 AWS Cost Explorer API（约 $0.01/次）。',
  },
  credits_summary: {
    availability: 'available',
    availability_note: null,
    credits: [
      {
        id: 'cred_1',
        source_payer_account_id: '111122223333',
        credit_name: 'AWS Activate Credit',
        remaining_amount: { amount_minor: 150_000_000, scale: 6, currency: 'USD' },
        applicable_products: ['AmazonLightsail'],
        expires_at: new Date(Date.now() + 10 * 86400_000).toISOString(),
        shared_status: 'payer_shared',
      },
    ],
    updated_at: '2026-12-31T12:00:00Z',
  },
  pending_alerts: [
    {
      id: 'cd_1',
      countdown_id: 'cd_1',
      kind: 'destruction_countdown',
      severity: 'high',
      title: '实例 web-box-1 待销毁倒计时',
      message: '将在 2 小时后执行保护检查并销毁',
      route: '/traffic/countdowns',
    },
  ],
  recent_jobs: [
    {
      id: 'job_1',
      batch_id: null,
      job_type: 'instance.start',
      target_type: 'instance',
      target_id: 'inst_1',
      target_generation: 2,
      status: 'succeeded',
      attempt_count: 1,
      max_attempts: 3,
      cloud_operation_id: 'op_1',
      error_code: null,
      error_message: null,
      next_retry_at: null,
      created_at: '2026-12-31T10:00:00Z',
      updated_at: '2026-12-31T10:01:00Z',
      finished_at: '2026-12-31T10:01:00Z',
    },
  ],
  generated_at: '2026-12-31T12:00:00Z',
}

export const sampleSearchResponse: ApiSchemas['SearchResponse'] = {
  query: 'tokyo',
  results: [
    {
      kind: 'instance',
      id: 'inst_tokyo_1',
      title: 'tokyo-edge-01',
      subtitle: '203.0.113.10 · ap-northeast-1',
      route: '/instances/inst_tokyo_1',
    },
    {
      kind: 'dns_binding',
      id: 'dns_tokyo_1',
      title: 'tokyo.example.com',
      subtitle: 'A 记录 · Cloudflare',
      route: '/dns/bindings/dns_tokyo_1',
    },
    {
      kind: 'user',
      id: 'usr_tokyo_ops',
      title: 'tokyo_operator',
      subtitle: 'member · ops@example.com',
      route: '/users/usr_tokyo_ops',
    },
  ],
}

export const sampleBudgets: ApiSchemas['CostBudget'][] = [
  {
    id: 'bdg_global_1',
    name: 'Global AWS Budget',
    source: 'aws_budgets',
    scope_type: 'global',
    scope_id: null,
    limit_amount: { amount_minor: 100_000_000, scale: 6, currency: 'USD' },
    actual_spend: { amount_minor: 85_000_000, scale: 6, currency: 'USD' },
    committed_estimate: { amount_minor: 90_000_000, scale: 6, currency: 'USD' },
    alert_percentages: [50, 80, 100],
    pause_create_on_exceeded: false,
  },
  {
    id: 'bdg_user_1',
    name: 'Alice Personal Budget',
    source: 'panel',
    scope_type: 'user',
    scope_id: 'usr_member_1',
    limit_amount: { amount_minor: 20_000_000, scale: 6, currency: 'USD' },
    actual_spend: { amount_minor: 12_000_000, scale: 6, currency: 'USD' },
    committed_estimate: undefined,
    alert_percentages: [50, 80],
    pause_create_on_exceeded: true,
  },
]
