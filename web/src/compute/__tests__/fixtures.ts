import type { ApiSchemas } from '@/api/client'

export const MOCK_COMPUTE_USERS: ApiSchemas['UserProfile'][] = [
  {
    id: 'usr_admin_1',
    username: 'rootadmin',
    email: 'admin@cloudpilot.local',
    display_name: '超级管理员',
    role: 'super_admin',
    disabled: false,
    expires_at: null,
    totp_enabled: true,
    passkey_count: 1,
    timezone: 'Asia/Shanghai',
    locale: 'zh-CN',
    reauthenticated_until: new Date(Date.now() + 240_000).toISOString(),
    created_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'usr_member_1',
    username: 'alice',
    email: 'alice@cloudpilot.local',
    display_name: 'Alice Chen',
    role: 'member',
    disabled: false,
    expires_at: '2027-06-01T00:00:00Z',
    totp_enabled: true,
    passkey_count: 0,
    timezone: 'Asia/Shanghai',
    locale: 'zh-CN',
    reauthenticated_until: new Date(Date.now() + 240_000).toISOString(),
    created_at: '2026-12-10T08:30:00Z',
  },
  {
    id: 'usr_readonly_1',
    username: 'auditor',
    email: 'auditor@cloudpilot.local',
    display_name: '只读观察员',
    role: 'readonly',
    disabled: false,
    expires_at: null,
    totp_enabled: false,
    passkey_count: 0,
    timezone: 'UTC',
    locale: 'zh-CN',
    reauthenticated_until: null,
    created_at: '2026-12-15T12:00:00Z',
  },
]

export const MOCK_ACCOUNTS: ApiSchemas['CloudAccount'][] = [
  {
    id: 'acc_prod_1',
    alias: '生产主账号-SG',
    aws_account_id: '123456789012',
    group_name: 'production',
    tags: { env: 'prod' },
    enabled: true,
    credential_count: 1,
    last_synced_at: '2026-12-31T12:00:00Z',
    sync_state: 'idle',
    created_at: '2026-12-01T00:00:00Z',
  },
]

export const MOCK_REGIONS: ApiSchemas['AccountRegionInfo'][] = [
  {
    region: 'ap-southeast-1',
    display_name: '亚太（新加坡）',
    availability_zones: ['ap-southeast-1a', 'ap-southeast-1b'],
    instance_count: 3,
    instance_quota: 20,
    static_ip_count: 2,
    static_ip_quota: 5,
    last_synced_at: '2026-12-31T12:00:00Z',
  },
]

export const MOCK_QUOTA: ApiSchemas['UserQuota'] = {
  user_id: 'usr_member_1',
  allowed_account_ids: ['acc_prod_1'],
  allowed_regions: ['ap-southeast-1'],
  allowed_bundles: ['nano_3_0', 'micro_3_0'],
  allowed_blueprints: ['ubuntu_24_04', 'windows_server_2022'],
  instances: { limit: 10, used: 3, reserved: 0, remaining: 7, reset_at: null },
  daily_creates: { limit: 5, used: 1, reserved: 0, remaining: 4, reset_at: null },
  monthly_traffic_bytes: {
    limit: 2199023255552,
    used: 536870912000,
    reserved: 0,
    remaining: 1662152343552,
    reset_at: null,
  },
  daily_ip_rotations: { limit: 6, used: 1, reserved: 0, remaining: 5, reset_at: null },
  ddns_records: { limit: 10, used: 2, reserved: 0, remaining: 8, reset_at: null },
  monthly_budget: { amount_minor: 50000000, scale: 6, currency: 'USD' },
  allow_destroy: true,
  allow_auto_destroy: false,
}

export const MOCK_BUNDLES: ApiSchemas['BundleCatalogItem'][] = [
  {
    bundle_id: 'nano_3_0',
    name: 'Nano 512MB',
    cpu_count: 2,
    ram_size_gb: 0.5,
    disk_size_gb: 20,
    transfer_per_month_gb: 1024,
    supported_platforms: ['linux'],
    price_per_month: { amount_minor: 5000000, scale: 6, currency: 'USD' },
    price_source: 'aws_lightsail_catalog',
    updated_at: '2026-12-31T00:00:00Z',
  },
  {
    bundle_id: 'micro_3_0',
    name: 'Micro 1GB',
    cpu_count: 2,
    ram_size_gb: 1,
    disk_size_gb: 40,
    transfer_per_month_gb: 2048,
    supported_platforms: ['linux', 'windows'],
    price_per_month: { amount_minor: 7000000, scale: 6, currency: 'USD' },
    price_source: 'aws_lightsail_catalog',
    updated_at: '2026-12-31T00:00:00Z',
  },
]

export const MOCK_BLUEPRINTS: ApiSchemas['BlueprintCatalogItem'][] = [
  {
    blueprint_id: 'ubuntu_24_04',
    name: 'Ubuntu 24.04 LTS',
    platform: 'linux',
    type: 'os',
    min_power: 0,
    is_active: true,
  },
  {
    blueprint_id: 'windows_server_2022',
    name: 'Windows Server 2022',
    platform: 'windows',
    type: 'os',
    min_power: 2,
    is_active: true,
  },
]

export const MOCK_INSTANCES: ApiSchemas['InstanceSummary'][] = [
  {
    id: 'inst_unlocked_1',
    generation: 3,
    account_id: 'acc_prod_1',
    account_alias: '生产主账号-SG',
    owner_user_id: 'usr_member_1',
    owner_username: 'alice',
    region: 'ap-southeast-1',
    availability_zone: 'ap-southeast-1a',
    cloud_name: 'cp-sg-edge-01',
    cloud_arn: 'arn:aws:lightsail:ap-southeast-1:123456789012:Instance/inst_unlocked_1',
    alias: 'edge-sg-01',
    platform: 'linux',
    blueprint_id: 'ubuntu_24_04',
    bundle_id: 'nano_3_0',
    state: 'running',
    public_ipv4: '203.0.113.10',
    private_ipv4: '10.0.1.10',
    ipv6_addresses: ['2001:db8::10'],
    ip_address_type: 'dualstack',
    is_static_ip: false,
    protection_locked: false,
    auto_destroy_authorized: false,
    active_lock_types: [],
    monitored: true,
    traffic_used_bytes: 107374182400,
    traffic_quota_bytes: 1099511627776,
    expires_at: '2027-02-01T00:00:00Z',
    tags: { env: 'prod', team: 'edge' },
    last_synced_at: '2026-12-31T12:30:00Z',
  },
  {
    id: 'inst_locked_2',
    generation: 5,
    account_id: 'acc_prod_1',
    account_alias: '生产主账号-SG',
    owner_user_id: 'usr_member_1',
    owner_username: 'alice',
    region: 'ap-southeast-1',
    availability_zone: 'ap-southeast-1b',
    cloud_name: 'cp-sg-win-02',
    cloud_arn: 'arn:aws:lightsail:ap-southeast-1:123456789012:Instance/inst_locked_2',
    alias: 'win-static-02',
    platform: 'windows',
    blueprint_id: 'windows_server_2022',
    bundle_id: 'micro_3_0',
    state: 'stopped',
    public_ipv4: '203.0.113.20',
    private_ipv4: '10.0.1.20',
    ipv6_addresses: [],
    ip_address_type: 'ipv4',
    is_static_ip: true,
    protection_locked: true,
    auto_destroy_authorized: false,
    active_lock_types: ['protection', 'breaker', 'deletion_countdown'],
    monitored: true,
    traffic_used_bytes: 950000000000,
    traffic_quota_bytes: 1099511627776,
    expires_at: null,
    tags: { env: 'staging' },
    last_synced_at: '2026-12-31T12:30:00Z',
  },
]

export const MOCK_INSTANCE_DETAIL: ApiSchemas['InstanceDetail'] = {
  ...MOCK_INSTANCES[0]!,
  cpu_count: 2,
  ram_size_gb: 0.5,
  disk_size_gb: 20,
  created_at_cloud: '2026-12-01T01:00:00Z',
  ssh_key_name: 'alice-sg-key',
  static_ip_id: null,
  dns_binding_ids: ['dns_b_1'],
  recent_jobs: [
    {
      id: 'job_1',
      job_type: 'instance.refresh',
      status: 'succeeded',
      attempt_count: 1,
      max_attempts: 3,
      created_at: '2026-12-31T12:00:00Z',
      updated_at: '2026-12-31T12:00:05Z',
      finished_at: '2026-12-31T12:00:05Z',
    },
  ],
}

export const MOCK_BREAKER_LOCKS: ApiSchemas['BreakerLock'][] = [
  {
    id: 'brk_1',
    instance_id: 'inst_locked_2',
    rule_id: 'rule_1',
    period: '2026-12',
    reason: '月流量超过 95% 阈值',
    evidence_used_bytes: 950000000000,
    evidence_threshold_bytes: 900000000000,
    status: 'active',
    locked_at: '2026-12-31T10:00:00Z',
  },
]

export const MOCK_COUNTDOWNS: ApiSchemas['DestructionCountdown'][] = [
  {
    id: 'cd_1',
    instance_id: 'inst_unlocked_1',
    instance_generation: 3,
    trigger_path: 'traffic_threshold',
    status: 'countdown_waiting',
    version: 2,
    notice_receipt_id: 'rcpt_1',
    notice_accepted_at: '2026-12-31T12:00:00Z',
    execute_after: '2027-01-01T00:00:00Z',
    snapshot_before_destroy: true,
    created_at: '2026-12-31T12:00:00Z',
  },
]

export const MOCK_TRAFFIC_RULES: ApiSchemas['TrafficRule'][] = [
  {
    id: 'rule_1',
    scope_type: 'instance',
    scope_id: 'inst_unlocked_1',
    enabled: true,
    version: 1,
    tiers: [{ tier_order: 1, threshold_kind: 'percent_bps', threshold_value: 8000, reserve_bytes: 0, action_mode: 'stop' }],
    auto_destroy_enabled: false,
    countdown_minutes: 30,
    accelerate_collection: false,
    block_create_on_exceed: false,
    action_mode: 'stop',
  },
]

export const MOCK_TEMPLATES: ApiSchemas['LaunchTemplate'][] = [
  {
    id: 'tpl_sg_1',
    name: '新加坡标准节点模板',
    version: 2,
    owner_user_id: 'usr_member_1',
    account_id: 'acc_prod_1',
    region: 'ap-southeast-1',
    blueprint_id: 'ubuntu_24_04',
    bundle_id: 'nano_3_0',
    ip_address_type: 'dualstack',
    has_startup_script: true,
    startup_script_sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    authorized_user_ids: ['usr_member_1'],
    created_at: '2026-12-20T00:00:00Z',
  },
]

export const MOCK_SSH_KEYS: ApiSchemas['SshKeyItem'][] = [
  {
    id: 'ssh_1',
    owner_user_id: 'usr_member_1',
    region: 'ap-southeast-1',
    name: 'alice-sg-key',
    fingerprint: 'SHA256:abc123def456',
    is_default: true,
    private_download_available: false,
    referenced_instance_count: 1,
    created_at: '2026-12-10T00:00:00Z',
  },
  {
    id: 'ssh_2',
    owner_user_id: 'usr_member_1',
    region: 'ap-southeast-1',
    name: 'fresh-generated-key',
    fingerprint: 'SHA256:xyz789',
    is_default: false,
    private_download_available: true,
    referenced_instance_count: 0,
    created_at: '2026-12-31T00:00:00Z',
  },
]

export const MOCK_FIREWALL_TEMPLATES: ApiSchemas['FirewallTemplate'][] = [
  {
    id: 'fw_tpl_1',
    name: 'Web HTTPS + SSH',
    description: '开放 22/80/443',
    rules: [
      { protocol: 'tcp', from_port: 22, to_port: 22, cidrs: ['0.0.0.0/0'] },
      { protocol: 'tcp', from_port: 443, to_port: 443, cidrs: ['0.0.0.0/0'], ipv6_cidrs: ['::/0'] },
    ],
    created_at: '2026-12-12T00:00:00Z',
  },
]

export const MOCK_SNAPSHOTS: ApiSchemas['SnapshotItem'][] = [
  {
    id: 'snap_1',
    owner_user_id: 'usr_member_1',
    account_id: 'acc_prod_1',
    region: 'ap-southeast-1',
    name: 'edge-sg-01-snap-1',
    source_instance_id: 'inst_unlocked_1',
    size_gb: 20,
    state: 'available',
    estimated_monthly_cost: { amount_minor: 1000000, scale: 6, currency: 'USD' },
    created_at: '2026-12-30T03:00:00Z',
  },
]

export const MOCK_SNAPSHOT_POLICIES: ApiSchemas['SnapshotPolicy'][] = [
  {
    id: 'spol_1',
    instance_id: 'inst_unlocked_1',
    cron_expr: '0 3 * * *',
    timezone: 'UTC',
    retain_count: 7,
    retain_days: 30,
    enabled: true,
  },
]

export const MOCK_STATIC_IPS: ApiSchemas['StaticIpItem'][] = [
  {
    id: 'sip_attached_1',
    owner_user_id: 'usr_member_1',
    account_id: 'acc_prod_1',
    region: 'ap-southeast-1',
    name: 'sg-win-static',
    ip_address: '203.0.113.20',
    is_attached: true,
    attached_instance_id: 'inst_locked_2',
    idle_cost_warning: false,
    created_at: '2026-12-15T00:00:00Z',
  },
  {
    id: 'sip_idle_2',
    owner_user_id: 'usr_member_1',
    account_id: 'acc_prod_1',
    region: 'ap-southeast-1',
    name: 'sg-idle-ip',
    ip_address: '203.0.113.99',
    is_attached: false,
    attached_instance_id: null,
    idle_cost_warning: true,
    created_at: '2026-12-20T00:00:00Z',
  },
]

export const MOCK_DISKS: ApiSchemas['DiskItem'][] = [
  {
    id: 'disk_sys_1',
    owner_user_id: 'usr_member_1',
    account_id: 'acc_prod_1',
    region: 'ap-southeast-1',
    name: 'edge-sg-01-sys',
    size_gb: 20,
    state: 'in-use',
    attached_instance_id: 'inst_unlocked_1',
    is_system_disk: true,
  },
  {
    id: 'disk_orphan_2',
    owner_user_id: 'usr_member_1',
    account_id: 'acc_prod_1',
    region: 'ap-southeast-1',
    name: 'data-volume-orphan',
    size_gb: 64,
    state: 'available',
    attached_instance_id: null,
    is_system_disk: false,
  },
]

