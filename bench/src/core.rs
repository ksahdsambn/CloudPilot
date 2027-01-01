//! Core pure-Rust benchmark domain models, deterministic PRNG/seed planner,
//! O(1)-memory latency histogram (with strict timeout accounting), 5s sampler
//! data structures, 24h RSS growth math, and automatic `PERF-01` threshold evaluator.
//!
//! Intentionally depends ONLY on `std`, `chrono`, `serde`, `serde_json`, and `uuid`
//! so both `cp-bench` and `tests/B11` integration tests share the exact same logic.

use chrono::{DateTime, Datelike, Duration, NaiveDate, SecondsFormat, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sqlx::types::Uuid;

/// Default fixed UTC clock (`>= 8th` day of UTC month so 7d 300s buckets never cross month boundary).
pub const DEFAULT_FIXED_CLOCK_UTC: &str = "2026-12-08T00:00:00Z";

/// Default benchmark mode (`Smoke` for E09/CI profiling, `Full` for F04 acceptance).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchMode {
    Smoke,
    Full,
}

impl BenchMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Full => "full",
        }
    }
}

/// Deterministic scale & workload parameters for `PERF-01`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScaleConfig {
    pub mode: BenchMode,
    pub users: usize,
    pub super_admins: usize,
    pub members: usize,
    pub readonly_users: usize,
    pub accounts: usize,
    pub instances: usize,
    pub hourly_days: usize,
    pub buckets_300s_days: usize,
    pub audit_rows: usize,
    pub concurrent_sessions: usize,
    pub target_read_rps: f64,
    pub target_action_rps: f64,
    pub warmup_secs: u64,
    pub steady_secs: u64,
    pub rounds: usize,
    pub sample_interval_secs: u64,
    pub heartbeat_every_samples: usize,
}

impl ScaleConfig {
    #[must_use]
    pub const fn for_mode(mode: BenchMode) -> Self {
        match mode {
            BenchMode::Full => Self {
                mode,
                users: 100,
                super_admins: 5,
                members: 85,
                readonly_users: 10,
                accounts: 20,
                instances: 1_000,
                hourly_days: 30,
                buckets_300s_days: 7,
                audit_rows: 1_000_000,
                concurrent_sessions: 100,
                target_read_rps: 200.0,
                target_action_rps: 10.0,
                warmup_secs: 300,
                steady_secs: 1_800,
                rounds: 3,
                sample_interval_secs: 5,
                heartbeat_every_samples: 12,
            },
            BenchMode::Smoke => Self {
                mode,
                users: 20,
                super_admins: 2,
                members: 15,
                readonly_users: 3,
                accounts: 4,
                instances: 100,
                hourly_days: 30,
                buckets_300s_days: 1,
                audit_rows: 10_000,
                concurrent_sessions: 20,
                target_read_rps: 100.0,
                target_action_rps: 10.0,
                warmup_secs: 10,
                steady_secs: 60,
                rounds: 1,
                sample_interval_secs: 5,
                heartbeat_every_samples: 6,
            },
        }
    }

    #[must_use]
    pub fn expected_hourly_rows(&self) -> usize {
        self.instances * self.hourly_days * 24
    }

    #[must_use]
    pub fn expected_300s_bucket_rows(&self) -> usize {
        self.instances * self.buckets_300s_days * 288
    }
}

/// Validate that the fixed UTC clock is on day `>= 8` of its UTC month so that
/// the trailing 7 days of 300s paired buckets sit completely inside the current billing month.
pub fn validate_fixed_clock(clock: DateTime<Utc>) -> Result<DateTime<Utc>, String> {
    if clock.day() < 8 {
        return Err(format!(
            "fixed UTC clock {} has day {} < 8; PERF-01 requires >= 8th day of UTC month so 7d 300s buckets stay inside current billing month",
            clock.to_rfc3339(),
            clock.day()
        ));
    }
    Ok(clock)
}

/// Parse an RFC-3339 UTC timestamp and validate the `>= 8th` day-of-month invariant.
pub fn parse_and_validate_clock(raw: &str) -> Result<DateTime<Utc>, String> {
    let dt = DateTime::parse_from_rfc3339(raw)
        .map_err(|e| format!("invalid RFC-3339 clock '{raw}': {e}"))?
        .with_timezone(&Utc);
    validate_fixed_clock(dt)
}

#[must_use]
pub fn first_day_of_utc_month(dt: DateTime<Utc>) -> NaiveDate {
    NaiveDate::from_ymd_opt(dt.year(), dt.month(), 1).expect("day 1 of valid month")
}

/// Deterministic SplitMix64 PRNG for bit-for-bit reproducible seed fixtures and load patterns.
#[derive(Clone, Debug)]
pub struct SeedRng {
    state: u64,
}

impl SeedRng {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    pub fn gen_range_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            return 0;
        }
        (self.next_u64() % (upper_exclusive as u64)) as usize
    }

    pub fn gen_range_u64(&mut self, low_inclusive: u64, high_exclusive: u64) -> u64 {
        if high_exclusive <= low_inclusive {
            return low_inclusive;
        }
        low_inclusive + (self.next_u64() % (high_exclusive - low_inclusive))
    }

    /// Generate a deterministic RFC-4122 UUID v4 from the PRNG stream.
    pub fn next_uuid_v4(&mut self) -> Uuid {
        let a = self.next_u64();
        let b = self.next_u64();
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&a.to_be_bytes());
        bytes[8..].copy_from_slice(&b.to_be_bytes());
        bytes[6] = (bytes[6] & 0x0F) | 0x40;
        bytes[8] = (bytes[8] & 0x3F) | 0x80;
        Uuid::from_bytes(bytes)
    }

    pub fn next_hex_token(&mut self, len_bytes: usize) -> String {
        let mut out = String::with_capacity(len_bytes * 2);
        let mut produced = 0usize;
        while produced < len_bytes {
            let val = self.next_u64().to_be_bytes();
            for byte in val {
                if produced >= len_bytes {
                    break;
                }
                use std::fmt::Write as _;
                let _ = write!(out, "{byte:02x}");
                produced += 1;
            }
        }
        out
    }
}

pub const BENCH_REGIONS: &[&str] = &[
    "us-east-1",
    "us-west-2",
    "eu-west-1",
    "ap-southeast-1",
    "ap-northeast-1",
    "ap-southeast-2",
    "ap-east-1",
];

pub const BENCH_BUNDLES: &[(&str, &str, i32, &str, i64)] = &[
    ("nano_3_0", "nano_3_0", 2, "5.000000", 1_000_000_000_000),
    ("micro_3_0", "micro_3_0", 2, "7.000000", 2_000_000_000_000),
    ("small_3_0", "small_3_0", 2, "12.000000", 3_000_000_000_000),
    (
        "medium_3_0",
        "medium_3_0",
        2,
        "24.000000",
        4_000_000_000_000,
    ),
    (
        "nano_ipv6_3_0",
        "nano_3_0",
        2,
        "4.000000",
        1_000_000_000_000,
    ),
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedUser {
    pub index: usize,
    pub id: Uuid,
    pub external_id: Uuid,
    pub username: String,
    pub email: String,
    pub role: String,
    pub api_token: String,
    pub api_token_prefix: String,
    pub session_token: String,
    pub csrf_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedAccount {
    pub index: usize,
    pub id: Uuid,
    pub external_id: Uuid,
    pub aws_account_id: String,
    pub alias: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedGrant {
    pub id: Uuid,
    pub tenant_user_id: Uuid,
    pub cloud_account_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedInstance {
    pub index: usize,
    pub id: Uuid,
    pub external_id: Uuid,
    pub cloud_account_id: Uuid,
    pub aws_account_id: String,
    pub tenant_user_id: Uuid,
    pub region: String,
    pub availability_zone: String,
    pub cloud_name: String,
    pub display_alias: String,
    pub arn: String,
    pub bundle_id: String,
    pub equivalence_group_key: String,
    pub blueprint_id: String,
    pub public_ipv4: Option<String>,
    pub private_ipv4: String,
    pub ip_address_type: String,
    pub base_hourly_bytes_in: u64,
    pub base_hourly_bytes_out: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SeedManifest {
    pub run_id: String,
    pub mode: BenchMode,
    pub smoke_only: bool,
    pub seed: u64,
    pub fixed_clock_utc: DateTime<Utc>,
    pub billing_period_month: NaiveDate,
    pub scale: ScaleConfig,
    pub users: Vec<SeedUser>,
    pub accounts: Vec<SeedAccount>,
    pub instances: Vec<SeedInstance>,
}

#[derive(Clone, Debug)]
pub struct SeedPlan {
    pub manifest: SeedManifest,
    pub grants: Vec<SeedGrant>,
}

impl SeedPlan {
    pub fn generate(
        run_id: impl Into<String>,
        mode: BenchMode,
        seed: u64,
        clock: DateTime<Utc>,
        override_scale: Option<ScaleConfig>,
    ) -> Result<Self, String> {
        let clock = validate_fixed_clock(clock)?;
        let scale = override_scale.unwrap_or_else(|| ScaleConfig::for_mode(mode));
        if scale.super_admins + scale.members + scale.readonly_users != scale.users {
            return Err(format!(
                "user role counts ({} + {} + {}) must sum to total users ({})",
                scale.super_admins, scale.members, scale.readonly_users, scale.users
            ));
        }
        if scale.super_admins == 0 {
            return Err("seed plan requires at least 1 super_admin".to_string());
        }
        if scale.accounts == 0 || scale.instances == 0 {
            return Err("seed plan requires at least 1 account and 1 instance".to_string());
        }
        if scale.instances < scale.users {
            return Err(format!(
                "instances ({}) must be >= users ({}) so every user (including readonly) owns at least 1 instance",
                scale.instances, scale.users
            ));
        }

        let mut rng = SeedRng::new(seed);
        let billing_month = first_day_of_utc_month(clock);

        let mut users = Vec::with_capacity(scale.users);
        for idx in 0..scale.users {
            let role = if idx < scale.super_admins {
                "super_admin"
            } else if idx < scale.super_admins + scale.members {
                "member"
            } else {
                "readonly"
            };
            let id = rng.next_uuid_v4();
            let external_id = rng.next_uuid_v4();
            let token_secret = rng.next_hex_token(24);
            let api_token = format!("cp_tok_v1_{token_secret}");
            let api_token_prefix = api_token[..16].to_string();
            let session_token = format!("cp_sess_{}", rng.next_hex_token(24));
            let csrf_token = format!("cp_csrf_{}", rng.next_hex_token(16));

            users.push(SeedUser {
                index: idx,
                id,
                external_id,
                username: format!("bench_{role}_{idx:03}"),
                email: format!("bench-{role}-{idx:03}@cloudpilot.local"),
                role: role.to_string(),
                api_token,
                api_token_prefix,
                session_token,
                csrf_token,
            });
        }

        let mut accounts = Vec::with_capacity(scale.accounts);
        for idx in 0..scale.accounts {
            let id = rng.next_uuid_v4();
            let external_id = rng.next_uuid_v4();
            let aws_num = 100_000_000_000u64
                + ((seed % 800_000_000_000u64) + idx as u64) % 899_999_999_999u64;
            accounts.push(SeedAccount {
                index: idx,
                id,
                external_id,
                aws_account_id: format!("{aws_num:012}"),
                alias: format!("bench-acct-{idx:02}"),
            });
        }

        // Grant every user (including readonly) access to accounts so fk_instances_owner_grant
        // and tenant-scoped read queries succeed without cross-tenant 404s.
        let mut grants = Vec::with_capacity(users.len() * accounts.len());
        for user in &users {
            for acct in &accounts {
                grants.push(SeedGrant {
                    id: rng.next_uuid_v4(),
                    tenant_user_id: user.id,
                    cloud_account_id: acct.id,
                });
            }
        }

        // Assign instances across ALL users (including readonly) deterministically so every
        // concurrent session owns >= 1 instance for Detail/Chart30d reads under FORCE RLS.
        let mut instances = Vec::with_capacity(scale.instances);
        for idx in 0..scale.instances {
            let id = rng.next_uuid_v4();
            let external_id = rng.next_uuid_v4();
            let acct_idx = idx % accounts.len();
            let owner_idx = idx % users.len();
            let region = BENCH_REGIONS[rng.gen_range_usize(BENCH_REGIONS.len())].to_string();
            let az = format!("{region}a");
            let bundle = BENCH_BUNDLES[rng.gen_range_usize(BENCH_BUNDLES.len())];
            let is_ipv6_only = bundle.0.contains("ipv6");
            let ip_type = if is_ipv6_only { "ipv6" } else { "dualstack" };
            let public_ipv4 = if is_ipv6_only {
                None
            } else {
                let oct3 = (idx / 250) % 250;
                let oct4 = (idx % 250) + 1;
                Some(format!("198.51.{}.{}", 100 + (oct3 % 100), oct4))
            };
            let private_ipv4 = format!("172.26.{}.{}", (idx / 250) % 250, (idx % 250) + 1);
            let cloud_name = format!("bench-inst-{idx:04}");
            let arn = format!(
                "arn:aws:lightsail:{region}:{}:Instance/{id}",
                accounts[acct_idx].aws_account_id
            );

            instances.push(SeedInstance {
                index: idx,
                id,
                external_id,
                cloud_account_id: accounts[acct_idx].id,
                aws_account_id: accounts[acct_idx].aws_account_id.clone(),
                tenant_user_id: users[owner_idx].id,
                region,
                availability_zone: az,
                cloud_name: cloud_name.clone(),
                display_alias: format!("Bench Node {idx:04}"),
                arn,
                bundle_id: bundle.0.to_string(),
                equivalence_group_key: bundle.1.to_string(),
                blueprint_id: "ubuntu_24_04".to_string(),
                public_ipv4,
                private_ipv4,
                ip_address_type: ip_type.to_string(),
                base_hourly_bytes_in: rng.gen_range_u64(5_000_000, 120_000_000),
                base_hourly_bytes_out: rng.gen_range_u64(15_000_000, 350_000_000),
            });
        }

        let manifest = SeedManifest {
            run_id: run_id.into(),
            mode,
            smoke_only: mode == BenchMode::Smoke,
            seed,
            fixed_clock_utc: clock,
            billing_period_month: billing_month,
            scale,
            users,
            accounts,
            instances,
        };

        Ok(Self { manifest, grants })
    }
}

/// Canonical PERF-01 workload endpoint categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadKind {
    List,
    Detail,
    Overview,
    Chart30d,
    ActionEnqueue,
}

impl WorkloadKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Detail => "detail",
            Self::Overview => "overview",
            Self::Chart30d => "chart_30d",
            Self::ActionEnqueue => "action_enqueue",
        }
    }
}

/// Exact PERF-01 read workload mix selector:
/// 50% list (50 rows), 25% detail, 15% overview, 10% 30-day instance chart.
pub struct ReadMixSelector;

impl ReadMixSelector {
    #[must_use]
    pub const fn from_pct(pct_0_to_99: u8) -> WorkloadKind {
        let p = pct_0_to_99 % 100;
        if p < 50 {
            WorkloadKind::List
        } else if p < 75 {
            WorkloadKind::Detail
        } else if p < 90 {
            WorkloadKind::Overview
        } else {
            WorkloadKind::Chart30d
        }
    }

    pub fn select(rng: &mut SeedRng) -> WorkloadKind {
        let bucket = (rng.next_u64() % 100) as u8;
        Self::from_pct(bucket)
    }
}

/// Outcome of a single HTTP benchmark request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestOutcome {
    Ok,
    HttpError(u16),
    TransportError,
    Timeout,
}

impl RequestOutcome {
    #[must_use]
    pub const fn is_error(self) -> bool {
        !matches!(self, Self::Ok)
    }

    #[must_use]
    pub const fn is_timeout(self) -> bool {
        matches!(self, Self::Timeout)
    }
}

/// Fixed-memory O(1)-space latency histogram in microseconds.
///
/// Resolution:
/// - `[0, 100ms)` -> 100 us buckets (`1,000` bins)
/// - `[100ms, 10s)` -> 1 ms buckets (`9,900` bins)
/// - `[10s, 60s)` -> 10 ms buckets (`5,000` bins)
/// - `[60s, 600s)` -> 100 ms buckets (`5,400` bins)
/// - `>= 600s` -> overflow bin
///
/// Guarantees ZERO unbounded memory growth across 24-hour soak runs while preserving
/// `<= 0.1 ms` accuracy in the `< 100ms` SLA zone and `<= 1 ms` accuracy up to `10s`.
#[derive(Clone, Debug)]
pub struct LatencyHistogram {
    b0: Vec<u64>,
    b1: Vec<u64>,
    b2: Vec<u64>,
    b3: Vec<u64>,
    overflow: u64,
    total_count: u64,
    error_count: u64,
    timeout_count: u64,
    http_error_count: u64,
    transport_error_count: u64,
    sum_us: u128,
    min_us: u64,
    max_us: u64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    const B0_LEN: usize = 1_000; // 0 .. 100_000 us @ 100 us
    const B1_LEN: usize = 9_900; // 100_000 .. 10_000_000 us @ 1_000 us
    const B2_LEN: usize = 5_000; // 10_000_000 .. 60_000_000 us @ 10_000 us
    const B3_LEN: usize = 5_400; // 60_000_000 .. 600_000_000 us @ 100_000 us

    #[must_use]
    pub fn new() -> Self {
        Self {
            b0: vec![0; Self::B0_LEN],
            b1: vec![0; Self::B1_LEN],
            b2: vec![0; Self::B2_LEN],
            b3: vec![0; Self::B3_LEN],
            overflow: 0,
            total_count: 0,
            error_count: 0,
            timeout_count: 0,
            http_error_count: 0,
            transport_error_count: 0,
            sum_us: 0,
            min_us: u64::MAX,
            max_us: 0,
        }
    }

    /// Record a request outcome AND latency in microseconds.
    /// Timeouts and errors are ALWAYS included in the latency histogram (never dropped).
    pub fn record_outcome(&mut self, latency_us: u64, outcome: RequestOutcome) {
        self.total_count += 1;
        self.sum_us += u128::from(latency_us);
        if latency_us < self.min_us {
            self.min_us = latency_us;
        }
        if latency_us > self.max_us {
            self.max_us = latency_us;
        }

        match outcome {
            RequestOutcome::Ok => {}
            RequestOutcome::HttpError(_) => {
                self.error_count += 1;
                self.http_error_count += 1;
            }
            RequestOutcome::TransportError => {
                self.error_count += 1;
                self.transport_error_count += 1;
            }
            RequestOutcome::Timeout => {
                self.error_count += 1;
                self.timeout_count += 1;
            }
        }

        if latency_us < 100_000 {
            let idx = (latency_us / 100) as usize;
            self.b0[idx] += 1;
        } else if latency_us < 10_000_000 {
            let idx = ((latency_us - 100_000) / 1_000) as usize;
            self.b1[idx] += 1;
        } else if latency_us < 60_000_000 {
            let idx = ((latency_us - 10_000_000) / 10_000) as usize;
            self.b2[idx] += 1;
        } else if latency_us < 600_000_000 {
            let idx = ((latency_us - 60_000_000) / 100_000) as usize;
            self.b3[idx] += 1;
        } else {
            self.overflow += 1;
        }
    }

    pub fn merge(&mut self, other: &Self) {
        if other.total_count == 0 {
            return;
        }
        for (a, b) in self.b0.iter_mut().zip(other.b0.iter()) {
            *a += *b;
        }
        for (a, b) in self.b1.iter_mut().zip(other.b1.iter()) {
            *a += *b;
        }
        for (a, b) in self.b2.iter_mut().zip(other.b2.iter()) {
            *a += *b;
        }
        for (a, b) in self.b3.iter_mut().zip(other.b3.iter()) {
            *a += *b;
        }
        self.overflow += other.overflow;
        self.total_count += other.total_count;
        self.error_count += other.error_count;
        self.timeout_count += other.timeout_count;
        self.http_error_count += other.http_error_count;
        self.transport_error_count += other.transport_error_count;
        self.sum_us += other.sum_us;
        if other.min_us < self.min_us {
            self.min_us = other.min_us;
        }
        if other.max_us > self.max_us {
            self.max_us = other.max_us;
        }
    }

    #[must_use]
    pub const fn total_count(&self) -> u64 {
        self.total_count
    }

    #[must_use]
    pub const fn error_count(&self) -> u64 {
        self.error_count
    }

    #[must_use]
    pub const fn timeout_count(&self) -> u64 {
        self.timeout_count
    }

    #[must_use]
    pub fn error_rate_pct(&self) -> f64 {
        if self.total_count == 0 {
            0.0
        } else {
            (self.error_count as f64 / self.total_count as f64) * 100.0
        }
    }

    #[must_use]
    pub fn mean_ms(&self) -> f64 {
        if self.total_count == 0 {
            0.0
        } else {
            (self.sum_us as f64 / self.total_count as f64) / 1_000.0
        }
    }

    #[must_use]
    pub fn min_ms(&self) -> f64 {
        if self.total_count == 0 {
            0.0
        } else {
            self.min_us as f64 / 1_000.0
        }
    }

    #[must_use]
    pub fn max_ms(&self) -> f64 {
        if self.total_count == 0 {
            0.0
        } else {
            self.max_us as f64 / 1_000.0
        }
    }

    /// Nearest-rank quantile calculation (`p` in `[0.0, 1.0]`), returning milliseconds.
    #[must_use]
    pub fn percentile_ms(&self, p: f64) -> f64 {
        if self.total_count == 0 {
            return 0.0;
        }
        let clamped = p.clamp(0.0, 1.0);
        let rank = ((clamped * self.total_count as f64).ceil() as u64).max(1);
        let mut cumulative = 0u64;

        for (i, &cnt) in self.b0.iter().enumerate() {
            cumulative += cnt;
            if cumulative >= rank {
                return (i as u64 * 100) as f64 / 1_000.0;
            }
        }
        for (i, &cnt) in self.b1.iter().enumerate() {
            cumulative += cnt;
            if cumulative >= rank {
                return (100_000 + i as u64 * 1_000) as f64 / 1_000.0;
            }
        }
        for (i, &cnt) in self.b2.iter().enumerate() {
            cumulative += cnt;
            if cumulative >= rank {
                return (10_000_000 + i as u64 * 10_000) as f64 / 1_000.0;
            }
        }
        for (i, &cnt) in self.b3.iter().enumerate() {
            cumulative += cnt;
            if cumulative >= rank {
                return (60_000_000 + i as u64 * 100_000) as f64 / 1_000.0;
            }
        }
        self.max_ms()
    }

    #[must_use]
    pub fn p50_ms(&self) -> f64 {
        self.percentile_ms(0.50)
    }

    #[must_use]
    pub fn p95_ms(&self) -> f64 {
        self.percentile_ms(0.95)
    }

    #[must_use]
    pub fn p99_ms(&self) -> f64 {
        self.percentile_ms(0.99)
    }

    #[must_use]
    pub fn summary(&self) -> CategoryLatencyStats {
        CategoryLatencyStats {
            count: self.total_count,
            errors: self.error_count,
            timeouts: self.timeout_count,
            http_errors: self.http_error_count,
            transport_errors: self.transport_error_count,
            error_rate_pct: self.error_rate_pct(),
            min_ms: self.min_ms(),
            mean_ms: self.mean_ms(),
            p50_ms: self.percentile_ms(0.50),
            p95_ms: self.percentile_ms(0.95),
            p99_ms: self.percentile_ms(0.99),
            max_ms: self.max_ms(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CategoryLatencyStats {
    pub count: u64,
    pub errors: u64,
    pub timeouts: u64,
    pub http_errors: u64,
    pub transport_errors: u64,
    pub error_rate_pct: f64,
    pub min_ms: f64,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RoundWorkloadSummary {
    pub round: usize,
    pub duration_secs: f64,
    pub read_rps_achieved: f64,
    pub action_rps_achieved: f64,
    pub list: CategoryLatencyStats,
    pub detail: CategoryLatencyStats,
    pub overview: CategoryLatencyStats,
    pub chart_30d: CategoryLatencyStats,
    pub action_enqueue: CategoryLatencyStats,
    pub overall: CategoryLatencyStats,
}

/// 5-second resource & queue sample written to `samples_5s.jsonl`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SampleRecord {
    pub timestamp_utc: DateTime<Utc>,
    pub elapsed_secs: f64,
    pub app_rss_bytes: u64,
    pub app_rss_mib: f64,
    pub postgres_rss_bytes: Option<u64>,
    pub postgres_rss_mib: Option<f64>,
    pub host_cpu_pct: f64,
    pub process_cpu_pct: Option<f64>,
    pub pg_pool_active: Option<u32>,
    pub pg_pool_idle: Option<u32>,
    pub pg_pool_wait_ms: Option<f64>,
    pub queue_depth: Option<u64>,
    pub oldest_queued_age_secs: Option<f64>,
    pub lease_lag_secs: Option<f64>,
    pub read_rps_instant: Option<f64>,
    pub action_rps_instant: Option<f64>,
    pub error_rate_pct_instant: Option<f64>,
}

/// Periodic checkpoint written to `soak_heartbeat.jsonl` for 24h daemon resilience.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HeartbeatCheckpoint {
    pub timestamp_utc: DateTime<Utc>,
    pub run_id: String,
    pub elapsed_secs: f64,
    pub sample_count: u64,
    pub current_rss_mib: f64,
    pub peak_rss_mib: f64,
    pub hour2_median_rss_mib: Option<f64>,
    pub latest_hour_median_rss_mib: Option<f64>,
    pub rss_growth_pct: Option<f64>,
    pub avg_host_cpu_pct: f64,
    pub queue_depth: Option<u64>,
    pub oldest_queued_age_secs: Option<f64>,
    pub total_requests: u64,
    pub total_errors: u64,
    pub error_rate_pct: f64,
}

/// Exact median of a slice of finite `f64` values.
#[must_use]
pub fn compute_median(values: &[f64]) -> Option<f64> {
    let mut clean: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if clean.is_empty() {
        return None;
    }
    clean.sort_by(f64::total_cmp);
    let mid = clean.len() / 2;
    if clean.len() % 2 == 1 {
        Some(clean[mid])
    } else {
        Some((clean[mid - 1] + clean[mid]) / 2.0)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RssGrowthReport {
    pub hour2_sample_count: usize,
    pub hour24_sample_count: usize,
    pub hour2_median_rss_mib: f64,
    pub hour24_median_rss_mib: f64,
    pub growth_pct: f64,
    pub within_10pct_limit: bool,
}

/// Calculate hour-24 vs hour-2 median RSS growth (`<= 10%` required by `PERF-01`).
///
/// - Hour 2 window: `elapsed_secs in [3600.0, 7200.0)`
/// - Hour 24 (final hour) window: `elapsed_secs in [end - 3600.0, end]` where `end >= 7200.0`.
pub fn compute_rss_growth_24h_vs_2h(
    samples: &[SampleRecord],
    expected_duration_secs: Option<f64>,
) -> Result<RssGrowthReport, String> {
    let max_elapsed = samples
        .iter()
        .map(|s| s.elapsed_secs)
        .fold(0.0_f64, f64::max);
    let end = expected_duration_secs.unwrap_or(max_elapsed);
    if end < 7200.0 {
        return Err(format!(
            "soak duration {end:.1}s is < 7200s; cannot compare hour-24 (final hour) against hour-2"
        ));
    }

    let h2_vals: Vec<f64> = samples
        .iter()
        .filter(|s| s.elapsed_secs >= 3600.0 && s.elapsed_secs < 7200.0)
        .map(|s| s.app_rss_mib)
        .collect();
    let last_hour_start = end - 3600.0;
    let h24_vals: Vec<f64> = samples
        .iter()
        .filter(|s| s.elapsed_secs >= last_hour_start && s.elapsed_secs <= end)
        .map(|s| s.app_rss_mib)
        .collect();

    let h2_med = compute_median(&h2_vals)
        .ok_or_else(|| "no RSS samples found in hour-2 window [3600s, 7200s)".to_string())?;
    let h24_med = compute_median(&h24_vals).ok_or_else(|| {
        format!("no RSS samples found in final-hour window [{last_hour_start:.0}s, {end:.0}s]")
    })?;

    if h2_med <= 0.0 {
        return Err("hour-2 median RSS must be > 0 MiB".to_string());
    }

    let growth_pct = ((h24_med - h2_med) / h2_med) * 100.0;
    Ok(RssGrowthReport {
        hour2_sample_count: h2_vals.len(),
        hour24_sample_count: h24_vals.len(),
        hour2_median_rss_mib: h2_med,
        hour24_median_rss_mib: h24_med,
        growth_pct,
        within_10pct_limit: h24_med <= h2_med * 1.10,
    })
}

/// Complete measured inputs for automatic `PERF-01` threshold evaluation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PerfMetricsInput {
    pub run_id: String,
    pub mode: BenchMode,
    pub target_read_rps: f64,
    pub target_action_rps: f64,
    pub worst_round: RoundWorkloadSummary,
    pub idle_rss_mib: Option<f64>,
    pub peak_rss_mib: f64,
    pub avg_host_cpu_pct: f64,
    pub collection_round_secs: Option<f64>,
    pub due_job_enqueue_lag_p95_secs: Option<f64>,
    pub fault_backlog_drain_secs: Option<f64>,
    pub rss_growth_24h: Option<RssGrowthReport>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ThresholdCheck {
    pub id: String,
    pub description: String,
    pub measured: f64,
    pub limit: f64,
    pub operator: String,
    pub unit: String,
    pub passed: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PerfEvaluationReport {
    pub run_id: String,
    pub mode: BenchMode,
    pub smoke_only: bool,
    pub acceptance_eligible: bool,
    pub overall_pass: bool,
    pub checks: Vec<ThresholdCheck>,
    pub failures: Vec<String>,
}

#[must_use]
pub fn evaluate_perf_01(input: &PerfMetricsInput) -> PerfEvaluationReport {
    let mut checks = Vec::new();
    let w = &input.worst_round;

    let push_le = |checks: &mut Vec<ThresholdCheck>,
                   id: &str,
                   desc: &str,
                   measured: f64,
                   limit: f64,
                   unit: &str| {
        let passed = measured.is_finite() && measured <= limit;
        checks.push(ThresholdCheck {
            id: id.to_string(),
            description: desc.to_string(),
            measured,
            limit,
            operator: "<=".to_string(),
            unit: unit.to_string(),
            passed,
        });
    };

    let push_lt = |checks: &mut Vec<ThresholdCheck>,
                   id: &str,
                   desc: &str,
                   measured: f64,
                   limit: f64,
                   unit: &str| {
        let passed = measured.is_finite() && measured < limit;
        checks.push(ThresholdCheck {
            id: id.to_string(),
            description: desc.to_string(),
            measured,
            limit,
            operator: "<".to_string(),
            unit: unit.to_string(),
            passed,
        });
    };

    let push_ge = |checks: &mut Vec<ThresholdCheck>,
                   id: &str,
                   desc: &str,
                   measured: f64,
                   limit: f64,
                   unit: &str| {
        let passed = measured.is_finite() && measured >= limit;
        checks.push(ThresholdCheck {
            id: id.to_string(),
            description: desc.to_string(),
            measured,
            limit,
            operator: ">=".to_string(),
            unit: unit.to_string(),
            passed,
        });
    };

    // Local reads
    push_le(
        &mut checks,
        "list_p95",
        "50-row instance list p95 latency",
        w.list.p95_ms,
        100.0,
        "ms",
    );
    push_le(
        &mut checks,
        "list_p99",
        "50-row instance list p99 latency",
        w.list.p99_ms,
        250.0,
        "ms",
    );
    push_le(
        &mut checks,
        "detail_p95",
        "Instance detail p95 latency",
        w.detail.p95_ms,
        100.0,
        "ms",
    );
    push_le(
        &mut checks,
        "detail_p99",
        "Instance detail p99 latency",
        w.detail.p99_ms,
        250.0,
        "ms",
    );
    push_le(
        &mut checks,
        "overview_p95",
        "Overview dashboard p95 latency",
        w.overview.p95_ms,
        250.0,
        "ms",
    );
    push_le(
        &mut checks,
        "overview_p99",
        "Overview dashboard p99 latency",
        w.overview.p99_ms,
        500.0,
        "ms",
    );
    push_le(
        &mut checks,
        "chart_30d_p95",
        "30-day instance chart p95 latency",
        w.chart_30d.p95_ms,
        250.0,
        "ms",
    );
    push_le(
        &mut checks,
        "chart_30d_p99",
        "30-day instance chart p99 latency",
        w.chart_30d.p99_ms,
        500.0,
        "ms",
    );

    // Action enqueue
    push_le(
        &mut checks,
        "action_enqueue_p95",
        "Status sync action enqueue p95 latency",
        w.action_enqueue.p95_ms,
        200.0,
        "ms",
    );
    push_le(
        &mut checks,
        "action_enqueue_p99",
        "Status sync action enqueue p99 latency",
        w.action_enqueue.p99_ms,
        500.0,
        "ms",
    );

    // Error rate (< 0.1%, timeouts included) and throughput
    push_lt(
        &mut checks,
        "error_rate_pct",
        "Overall unexpected error rate (timeouts included)",
        w.overall.error_rate_pct,
        0.1,
        "%",
    );
    push_ge(
        &mut checks,
        "read_throughput_rps",
        "Achieved read RPS (>= 95% of target)",
        w.read_rps_achieved,
        input.target_read_rps * 0.95,
        "req/s",
    );
    push_ge(
        &mut checks,
        "action_throughput_rps",
        "Achieved action enqueue RPS (>= 95% of target)",
        w.action_rps_achieved,
        input.target_action_rps * 0.95,
        "req/s",
    );

    // Resources
    if let Some(idle_rss) = input.idle_rss_mib {
        push_le(
            &mut checks,
            "idle_rss_mib",
            "Application container idle RSS",
            idle_rss,
            200.0,
            "MiB",
        );
    }
    push_le(
        &mut checks,
        "peak_rss_mib",
        "Application container mixed-load peak RSS",
        input.peak_rss_mib,
        768.0,
        "MiB",
    );
    push_le(
        &mut checks,
        "avg_host_cpu_pct",
        "Steady-state normalized whole-host CPU",
        input.avg_host_cpu_pct,
        80.0,
        "%",
    );

    // Collection & fault & 24h soak
    if let Some(collection_secs) = input.collection_round_secs {
        push_le(
            &mut checks,
            "collection_round_secs",
            "1,000-instance collection round duration (100ms / 40 RPS)",
            collection_secs,
            240.0,
            "s",
        );
    }
    if let Some(due_lag) = input.due_job_enqueue_lag_p95_secs {
        push_le(
            &mut checks,
            "due_job_enqueue_lag_p95_secs",
            "Due scheduled job enqueue lag p95",
            due_lag,
            5.0,
            "s",
        );
    }
    if let Some(drain_secs) = input.fault_backlog_drain_secs {
        push_le(
            &mut checks,
            "fault_backlog_drain_secs",
            "Fault backlog drain duration after 5% throttle + 60s outage",
            drain_secs,
            600.0,
            "s",
        );
    }
    if let Some(growth) = &input.rss_growth_24h {
        push_le(
            &mut checks,
            "rss_24h_growth_pct",
            "24h hour-24 vs hour-2 median RSS growth",
            growth.growth_pct,
            10.0,
            "%",
        );
    }

    let failures: Vec<String> = checks
        .iter()
        .filter(|c| !c.passed)
        .map(|c| {
            format!(
                "{} ({}): measured {:.3} {} {} limit {:.3} {}",
                c.id, c.description, c.measured, c.unit, c.operator, c.limit, c.unit
            )
        })
        .collect();

    let overall_pass = failures.is_empty();
    let smoke_only = input.mode == BenchMode::Smoke;
    let acceptance_eligible = !smoke_only && overall_pass;

    PerfEvaluationReport {
        run_id: input.run_id.clone(),
        mode: input.mode,
        smoke_only,
        acceptance_eligible,
        overall_pass,
        checks,
        failures,
    }
}

/// Merge a worst-case round across multiple steady rounds (selecting the worst p95/p99/error per metric
/// or worst round by max p99/error rate as required by PERF-01 "保留最差结果").
#[must_use]
pub fn select_worst_round(rounds: &[RoundWorkloadSummary]) -> Option<RoundWorkloadSummary> {
    if rounds.is_empty() {
        return None;
    }
    let mut worst = rounds[0].clone();
    for r in rounds.iter().skip(1) {
        if r.overall.error_rate_pct > worst.overall.error_rate_pct {
            worst.overall.error_rate_pct = r.overall.error_rate_pct;
        }
        if r.list.p95_ms > worst.list.p95_ms {
            worst.list.p95_ms = r.list.p95_ms;
        }
        if r.list.p99_ms > worst.list.p99_ms {
            worst.list.p99_ms = r.list.p99_ms;
        }
        if r.detail.p95_ms > worst.detail.p95_ms {
            worst.detail.p95_ms = r.detail.p95_ms;
        }
        if r.detail.p99_ms > worst.detail.p99_ms {
            worst.detail.p99_ms = r.detail.p99_ms;
        }
        if r.overview.p95_ms > worst.overview.p95_ms {
            worst.overview.p95_ms = r.overview.p95_ms;
        }
        if r.overview.p99_ms > worst.overview.p99_ms {
            worst.overview.p99_ms = r.overview.p99_ms;
        }
        if r.chart_30d.p95_ms > worst.chart_30d.p95_ms {
            worst.chart_30d.p95_ms = r.chart_30d.p95_ms;
        }
        if r.chart_30d.p99_ms > worst.chart_30d.p99_ms {
            worst.chart_30d.p99_ms = r.chart_30d.p99_ms;
        }
        if r.action_enqueue.p95_ms > worst.action_enqueue.p95_ms {
            worst.action_enqueue.p95_ms = r.action_enqueue.p95_ms;
        }
        if r.action_enqueue.p99_ms > worst.action_enqueue.p99_ms {
            worst.action_enqueue.p99_ms = r.action_enqueue.p99_ms;
        }
        if r.read_rps_achieved < worst.read_rps_achieved {
            worst.read_rps_achieved = r.read_rps_achieved;
        }
        if r.action_rps_achieved < worst.action_rps_achieved {
            worst.action_rps_achieved = r.action_rps_achieved;
        }
    }
    Some(worst)
}

/// Format an integer timestamp helper for seed buckets (pure helper).
#[must_use]
pub fn utc_timestamp_ymd_hms(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(year, month, day, hour, min, sec)
        .single()
        .expect("valid UTC timestamp")
}

/// Compute trailing hourly start timestamp (`clock - 30d`).
#[must_use]
pub fn thirty_days_before(clock: DateTime<Utc>) -> DateTime<Utc> {
    clock - Duration::days(30)
}

/// Format the `Chart30d` query string using `Z`-suffixed UTC RFC-3339 timestamps
/// (never unencoded `+00:00`, which `application/x-www-form-urlencoded` decodes as space).
#[must_use]
pub fn format_chart_query(clock: DateTime<Utc>) -> String {
    let start = thirty_days_before(clock);
    format!(
        "granularity=hourly&start={}&end={}&limit=200",
        start.to_rfc3339_opts(SecondsFormat::Secs, true),
        clock.to_rfc3339_opts(SecondsFormat::Secs, true),
    )
}

/// Resolve the strict RLS-visible instance IDs for a session user.
///
/// `super_admin` can access all seeded instances; `member` and `readonly` users
/// ONLY query instances they own (`tenant_user_id == user.id`) and NEVER fall back
/// to cross-tenant instances.
pub fn owned_instance_ids_for_user(
    manifest: &SeedManifest,
    user: &SeedUser,
) -> Result<Vec<Uuid>, String> {
    if user.role == "super_admin" {
        return Ok(manifest.instances.iter().map(|i| i.id).collect());
    }
    let owned: Vec<Uuid> = manifest
        .instances
        .iter()
        .filter(|i| i.tenant_user_id == user.id)
        .map(|i| i.id)
        .collect();
    if owned.is_empty() {
        return Err(format!(
            "user '{}' (role={}) owns 0 instances; refusing cross-tenant fallback",
            user.username, user.role
        ));
    }
    Ok(owned)
}
