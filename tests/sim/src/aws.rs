//! Deterministic AWS simulator (`SimAwsSuite`) implementing all 7 `cp_core::traits` AWS clients.

use crate::clock::SimClock;
use crate::faults::{
    FaultQueue, FaultTarget, OutageWindow, RecordedCallOutcome, RecordedCloudCall, SimFault,
};
use async_trait::async_trait;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use cp_core::*;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
pub struct PaginatedResponse<T> {
    pub items: Vec<T>,
    pub next_page_token: Option<String>,
    pub page_number: u32,
}

#[derive(Clone, Debug)]
pub struct SimStaticIp {
    pub name: String,
    pub arn: String,
    pub region: String,
    pub ip_address: IpAddr,
    pub attached_to: Option<String>,
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct SimSnapshot {
    pub name: String,
    pub arn: String,
    pub region: String,
    pub source_instance_name: String,
    pub created_at: DateTime<Utc>,
    pub state: String,
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct SimRoleConfig {
    pub role_arn: String,
    pub expected_external_id: Option<String>,
    pub allowed: bool,
}

#[derive(Clone, Debug)]
pub struct SimAssumedSessionRecord {
    pub role_arn: String,
    pub session_name: String,
    pub access_key_id: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Configurable metric series behavior for `GetInstanceMetricData`.
#[derive(Clone, Debug)]
pub enum MetricSeriesMode {
    Normal {
        bytes_per_bucket: f64,
    },
    Delayed {
        bytes_per_bucket: f64,
        omit_trailing_buckets: usize,
    },
    Partial {
        bytes_per_bucket: f64,
        drop_every_nth: usize,
    },
    Missing,
    NegativeAnomaly {
        normal_bytes: f64,
        anomaly_value: f64,
    },
    Stale {
        bytes_per_bucket: f64,
        stale_offset_seconds: i64,
    },
    Custom(Vec<LightsailMetricDatapoint>),
}

/// Configurable Windows `GetInstanceAccessDetails` simulation mode (`lightsail_rules.md` §6).
#[derive(Clone, Debug)]
pub enum WindowsAccessMode {
    DefaultKeyPair {
        password: String,
    },
    CustomKeyPair {
        key_pair_name: String,
        ciphertext: String,
    },
    PendingPassword,
}

#[derive(Clone, Debug)]
pub enum CostSimulatorMode {
    Available {
        rows: Vec<CostQueryRow>,
        forecast: Option<Money>,
    },
    Empty,
    Delayed {
        rows: Vec<CostQueryRow>,
        forecast: Option<Money>,
    },
    Unavailable,
    PermissionDenied,
}

#[derive(Clone, Debug)]
pub enum CreditsSimulatorMode {
    Available(Vec<BillingCreditItem>),
    Empty,
    Unavailable,
    PermissionDenied,
}

#[derive(Clone, Debug)]
pub enum BudgetsSimulatorMode {
    Available(Vec<AwsBudgetItem>),
    Empty,
    Unavailable,
    PermissionDenied,
}

#[derive(Clone, Debug)]
struct AccountRegionInstance {
    info: LightsailInstanceInfo,
    ports: Vec<LightsailPortInfo>,
    key_pair_name: Option<String>,
    sticky_dynamic_ip: bool,
    windows_access_override: Option<WindowsAccessMode>,
}

type SimKeyPairRecord = (String, BTreeMap<String, String>);

#[derive(Debug)]
struct SimAwsState {
    next_seq: u64,
    next_ip_octet: u32,
    next_op_id: u64,
    next_change_id: u64,
    page_size: usize,
    regions: Vec<LightsailRegionInfo>,
    bundles_by_region: BTreeMap<String, Vec<LightsailBundleInfo>>,
    blueprints_by_region: BTreeMap<String, Vec<LightsailBlueprintInfo>>,
    instances: BTreeMap<(String, String, String), AccountRegionInstance>,
    static_ips: BTreeMap<(String, String, String), SimStaticIp>,
    snapshots: BTreeMap<(String, String, String), SimSnapshot>,
    key_pairs: BTreeMap<(String, String, String), SimKeyPairRecord>,
    operations: BTreeMap<(String, String, String), LightsailOperationInfo>,
    metric_modes: BTreeMap<(String, String, String, String), MetricSeriesMode>,
    service_quotas: BTreeMap<(String, String, String, String), ServiceQuotaItem>,
    roles: BTreeMap<String, SimRoleConfig>,
    issued_sessions: Vec<SimAssumedSessionRecord>,
    r53_zones: BTreeMap<(String, String), Route53HostedZone>,
    r53_records: BTreeMap<(String, String), Vec<Route53RecordSet>>,
    r53_changes: BTreeMap<(String, String), (String, u32)>,
    cost_modes: BTreeMap<String, CostSimulatorMode>,
    credits_modes: BTreeMap<String, CreditsSimulatorMode>,
    budgets_modes: BTreeMap<String, BudgetsSimulatorMode>,
    faults: FaultQueue,
    recorded_calls: Vec<RecordedCloudCall>,
    static_ip_quota_per_region: usize,
    pending_windows_password_age_minutes: i64,
}

impl SimAwsState {
    fn new() -> Self {
        let regions = default_regions();
        let mut bundles_by_region = BTreeMap::new();
        let mut blueprints_by_region = BTreeMap::new();
        for r in &regions {
            bundles_by_region.insert(r.name.clone(), default_bundles_for_region(&r.name));
            blueprints_by_region.insert(r.name.clone(), default_blueprints());
        }
        Self {
            next_seq: 0,
            next_ip_octet: 10,
            next_op_id: 0,
            next_change_id: 0,
            page_size: 50,
            regions,
            bundles_by_region,
            blueprints_by_region,
            instances: BTreeMap::new(),
            static_ips: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            key_pairs: BTreeMap::new(),
            operations: BTreeMap::new(),
            metric_modes: BTreeMap::new(),
            service_quotas: BTreeMap::new(),
            roles: BTreeMap::new(),
            issued_sessions: Vec::new(),
            r53_zones: BTreeMap::new(),
            r53_records: BTreeMap::new(),
            r53_changes: BTreeMap::new(),
            cost_modes: BTreeMap::new(),
            credits_modes: BTreeMap::new(),
            budgets_modes: BTreeMap::new(),
            faults: FaultQueue::default(),
            recorded_calls: Vec::new(),
            static_ip_quota_per_region: 5,
            pending_windows_password_age_minutes: 0,
        }
    }

    fn alloc_ipv4(&mut self) -> IpAddr {
        self.next_ip_octet += 1;
        let n = self.next_ip_octet;
        let c = ((n / 250) % 250) as u8;
        let d = ((n % 250) + 1) as u8;
        IpAddr::V4(Ipv4Addr::new(198, 51, c, d))
    }

    fn alloc_private_ipv4(&mut self) -> IpAddr {
        let n = self.next_ip_octet + 1;
        let c = ((n / 250) % 250) as u8;
        let d = ((n % 250) + 1) as u8;
        IpAddr::V4(Ipv4Addr::new(172, 26, c, d))
    }

    fn alloc_ipv6(&mut self) -> IpAddr {
        let seg = (self.next_ip_octet + 1) as u16;
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, seg))
    }

    #[allow(clippy::too_many_arguments)]
    fn push_call(
        &mut self,
        service: &str,
        operation: &str,
        ctx: &CloudCallContext,
        target: &str,
        page: Option<u32>,
        now: DateTime<Utc>,
        outcome: RecordedCallOutcome,
    ) {
        self.next_seq += 1;
        self.recorded_calls.push(RecordedCloudCall {
            seq: self.next_seq,
            service: service.to_string(),
            operation: operation.to_string(),
            aws_account_id: ctx.aws_account_id.0.clone(),
            region: ctx.region.clone(),
            target: target.to_string(),
            page,
            timestamp: now,
            outcome,
        });
    }

    fn check_pre_commit(
        &mut self,
        service: &str,
        operation: &str,
        ctx: &CloudCallContext,
        target: &str,
        page: Option<u32>,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        if self.faults.active_outage(now, service, &ctx.region) {
            self.push_call(
                service,
                operation,
                ctx,
                target,
                page,
                now,
                RecordedCallOutcome::Outage,
            );
            return Err(CoreError::new(
                ErrorCode::ProviderTimeout,
                format!(
                    "simulated cloud outage on {service}:{operation} in {}",
                    ctx.region
                ),
            ));
        }
        if let Some(fault) =
            self.faults
                .pop_pre_commit(operation, &ctx.region, &ctx.aws_account_id.0, target, page)
        {
            self.push_call(service, operation, ctx, target, page, now, fault.outcome());
            return Err(fault.to_core_error(operation));
        }
        Ok(())
    }

    fn finish_call_with_post_commit(
        &mut self,
        service: &str,
        operation: &str,
        ctx: &CloudCallContext,
        target: &str,
        page: Option<u32>,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        if let Some(fault) =
            self.faults
                .pop_post_commit(operation, &ctx.region, &ctx.aws_account_id.0, target, page)
        {
            self.push_call(service, operation, ctx, target, page, now, fault.outcome());
            return Err(fault.to_core_error(operation));
        }
        self.push_call(
            service,
            operation,
            ctx,
            target,
            page,
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(())
    }

    fn record_operation(
        &mut self,
        ctx: &CloudCallContext,
        operation_type: &str,
        resource_name: &str,
        now: DateTime<Utc>,
    ) -> LightsailOperationInfo {
        self.next_op_id += 1;
        let op = LightsailOperationInfo {
            id: format!("op-{:06}", self.next_op_id),
            operation_type: operation_type.to_string(),
            status: "Succeeded".to_string(),
            resource_name: resource_name.to_string(),
            created_at: now,
            error_code: None,
            error_details: None,
        };
        self.operations.insert(
            (
                ctx.aws_account_id.0.clone(),
                ctx.region.clone(),
                op.id.clone(),
            ),
            op.clone(),
        );
        op
    }
}

#[derive(Clone)]
pub struct SimAwsSuite {
    pub clock: SimClock,
    state: Arc<Mutex<SimAwsState>>,
}

impl SimAwsSuite {
    #[must_use]
    pub fn new(initial_time: DateTime<Utc>) -> Self {
        Self {
            clock: SimClock::new(initial_time),
            state: Arc::new(Mutex::new(SimAwsState::new())),
        }
    }

    #[must_use]
    pub fn with_clock(clock: SimClock) -> Self {
        Self {
            clock,
            state: Arc::new(Mutex::new(SimAwsState::new())),
        }
    }

    pub fn set_page_size(&self, page_size: usize) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.page_size = page_size.max(1);
    }

    pub fn set_windows_pending_password_age_minutes(&self, minutes: i64) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.pending_windows_password_age_minutes = minutes.max(0);
    }

    pub fn seed_instance(&self, aws_account_id: &str, instance: LightsailInstanceInfo) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let ports = default_ports_for_blueprint(&instance.blueprint_id);
        let key = (
            aws_account_id.to_string(),
            instance.region.clone(),
            instance.name.clone(),
        );
        st.instances.insert(
            key,
            AccountRegionInstance {
                info: instance,
                ports,
                key_pair_name: Some("LightsailDefaultKeyPair".to_string()),
                sticky_dynamic_ip: false,
                windows_access_override: None,
            },
        );
    }

    pub fn seed_bundle(&self, region: &str, bundle: LightsailBundleInfo) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let list = st.bundles_by_region.entry(region.to_string()).or_default();
        list.retain(|b| b.bundle_id != bundle.bundle_id);
        list.push(bundle);
    }

    pub fn seed_blueprint(&self, region: &str, blueprint: LightsailBlueprintInfo) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let list = st
            .blueprints_by_region
            .entry(region.to_string())
            .or_default();
        list.retain(|b| b.blueprint_id != blueprint.blueprint_id);
        list.push(blueprint);
    }

    pub fn seed_service_quota(
        &self,
        aws_account_id: &str,
        region: &str,
        service_code: &str,
        item: ServiceQuotaItem,
    ) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.service_quotas.insert(
            (
                aws_account_id.to_string(),
                region.to_string(),
                service_code.to_string(),
                item.quota_code.clone(),
            ),
            item,
        );
    }

    pub fn configure_role(
        &self,
        role_arn: &str,
        expected_external_id: Option<String>,
        allowed: bool,
    ) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.roles.insert(
            role_arn.to_string(),
            SimRoleConfig {
                role_arn: role_arn.to_string(),
                expected_external_id,
                allowed,
            },
        );
    }

    pub fn set_metric_mode(
        &self,
        aws_account_id: &str,
        region: &str,
        instance_name: &str,
        metric_name: &str,
        mode: MetricSeriesMode,
    ) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.metric_modes.insert(
            (
                aws_account_id.to_string(),
                region.to_string(),
                instance_name.to_string(),
                metric_name.to_string(),
            ),
            mode,
        );
    }

    pub fn set_windows_access_mode(
        &self,
        aws_account_id: &str,
        region: &str,
        instance_name: &str,
        mode: WindowsAccessMode,
    ) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        if let Some(inst) = st.instances.get_mut(&(
            aws_account_id.to_string(),
            region.to_string(),
            instance_name.to_string(),
        )) {
            inst.windows_access_override = Some(mode);
        }
    }

    pub fn set_sticky_dynamic_ip(
        &self,
        aws_account_id: &str,
        region: &str,
        instance_name: &str,
        sticky: bool,
    ) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        if let Some(inst) = st.instances.get_mut(&(
            aws_account_id.to_string(),
            region.to_string(),
            instance_name.to_string(),
        )) {
            inst.sticky_dynamic_ip = sticky;
        }
    }

    pub fn seed_hosted_zone(&self, aws_account_id: &str, zone: Route53HostedZone) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.r53_zones
            .insert((aws_account_id.to_string(), zone.id.clone()), zone);
    }

    pub fn seed_r53_record(&self, aws_account_id: &str, zone_id: &str, record: Route53RecordSet) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let entry = st
            .r53_records
            .entry((aws_account_id.to_string(), zone_id.to_string()))
            .or_default();
        entry.retain(|r| !(r.name == record.name && r.record_type == record.record_type));
        entry.push(record);
    }

    pub fn set_cost_mode(&self, aws_account_id: &str, mode: CostSimulatorMode) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.cost_modes.insert(aws_account_id.to_string(), mode);
    }

    pub fn set_credits_mode(&self, aws_account_id: &str, mode: CreditsSimulatorMode) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.credits_modes.insert(aws_account_id.to_string(), mode);
    }

    pub fn set_budgets_mode(&self, aws_account_id: &str, mode: BudgetsSimulatorMode) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.budgets_modes.insert(aws_account_id.to_string(), mode);
    }

    pub fn inject_fault(&self, operation: &str, fault: SimFault) {
        self.inject_scoped_fault(FaultTarget::operation(operation), fault);
    }

    pub fn inject_scoped_fault(&self, target: FaultTarget, fault: SimFault) {
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.faults.push(target, fault);
    }

    pub fn trigger_outage(&self, duration: Duration) {
        let until = self.clock.now_utc() + duration;
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.faults.outages.push(OutageWindow {
            service: None,
            region: None,
            until,
        });
    }

    pub fn trigger_outage_60s(&self) {
        self.trigger_outage(Duration::seconds(60));
    }

    pub fn trigger_scoped_outage(
        &self,
        service: Option<String>,
        region: Option<String>,
        duration: Duration,
    ) {
        let until = self.clock.now_utc() + duration;
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.faults.outages.push(OutageWindow {
            service,
            region,
            until,
        });
    }

    #[must_use]
    pub fn recorded_calls(&self) -> Vec<RecordedCloudCall> {
        self.state
            .lock()
            .expect("aws sim mutex poisoned")
            .recorded_calls
            .clone()
    }

    pub fn clear_recorded_calls(&self) {
        self.state
            .lock()
            .expect("aws sim mutex poisoned")
            .recorded_calls
            .clear();
    }

    pub fn assert_call_sequence(&self, expected: &[(&str, &str)]) {
        let calls = self.recorded_calls();
        let actual: Vec<(&str, &str)> = calls
            .iter()
            .map(|c| (c.service.as_str(), c.operation.as_str()))
            .collect();
        assert_eq!(actual.as_slice(), expected, "unexpected AWS call sequence");
    }

    #[must_use]
    pub fn inspect_instance_direct(
        &self,
        aws_account_id: &str,
        region: &str,
        name: &str,
    ) -> Option<LightsailInstanceInfo> {
        self.state
            .lock()
            .expect("aws sim mutex poisoned")
            .instances
            .get(&(
                aws_account_id.to_string(),
                region.to_string(),
                name.to_string(),
            ))
            .map(|i| i.info.clone())
    }

    #[must_use]
    pub fn inspect_static_ips_direct(
        &self,
        aws_account_id: &str,
        region: &str,
    ) -> Vec<SimStaticIp> {
        self.state
            .lock()
            .expect("aws sim mutex poisoned")
            .static_ips
            .iter()
            .filter(|((acc, reg, _), _)| acc == aws_account_id && reg == region)
            .map(|(_, ip)| ip.clone())
            .collect()
    }

    #[must_use]
    pub fn inspect_snapshots_direct(&self, aws_account_id: &str, region: &str) -> Vec<SimSnapshot> {
        self.state
            .lock()
            .expect("aws sim mutex poisoned")
            .snapshots
            .iter()
            .filter(|((acc, reg, _), _)| acc == aws_account_id && reg == region)
            .map(|(_, s)| s.clone())
            .collect()
    }

    #[must_use]
    pub fn issued_sessions(&self) -> Vec<SimAssumedSessionRecord> {
        self.state
            .lock()
            .expect("aws sim mutex poisoned")
            .issued_sessions
            .clone()
    }

    #[must_use]
    pub fn is_session_valid(&self, session: &AssumedRoleSession) -> bool {
        self.clock.now_utc() < session.expiration
    }

    pub async fn get_instances_paginated(
        &self,
        ctx: &CloudCallContext,
        page_token: Option<&str>,
    ) -> CoreResult<PaginatedResponse<LightsailInstanceInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let (offset, page_num) = parse_page_token(page_token)?;
        st.check_pre_commit("lightsail", "GetInstances", ctx, "*", Some(page_num), now)?;

        let all: Vec<LightsailInstanceInfo> = st
            .instances
            .iter()
            .filter(|((acc, reg, _), _)| acc == &ctx.aws_account_id.0 && reg == &ctx.region)
            .map(|(_, entry)| entry.info.clone())
            .collect();
        let resp = paginate_slice(&all, offset, st.page_size, page_num);
        st.push_call(
            "lightsail",
            "GetInstances",
            ctx,
            "*",
            Some(page_num),
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(resp)
    }

    pub async fn get_bundles_paginated(
        &self,
        ctx: &CloudCallContext,
        page_token: Option<&str>,
    ) -> CoreResult<PaginatedResponse<LightsailBundleInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let (offset, page_num) = parse_page_token(page_token)?;
        st.check_pre_commit("lightsail", "GetBundles", ctx, "*", Some(page_num), now)?;

        let all = st
            .bundles_by_region
            .get(&ctx.region)
            .cloned()
            .unwrap_or_else(|| default_bundles_for_region(&ctx.region));
        let resp = paginate_slice(&all, offset, st.page_size, page_num);
        st.push_call(
            "lightsail",
            "GetBundles",
            ctx,
            "*",
            Some(page_num),
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(resp)
    }

    pub async fn get_blueprints_paginated(
        &self,
        ctx: &CloudCallContext,
        page_token: Option<&str>,
    ) -> CoreResult<PaginatedResponse<LightsailBlueprintInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let (offset, page_num) = parse_page_token(page_token)?;
        st.check_pre_commit("lightsail", "GetBlueprints", ctx, "*", Some(page_num), now)?;

        let all = st
            .blueprints_by_region
            .get(&ctx.region)
            .cloned()
            .unwrap_or_else(default_blueprints);
        let resp = paginate_slice(&all, offset, st.page_size, page_num);
        st.push_call(
            "lightsail",
            "GetBlueprints",
            ctx,
            "*",
            Some(page_num),
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(resp)
    }
}

fn parse_page_token(token: Option<&str>) -> CoreResult<(usize, u32)> {
    match token {
        None => Ok((0, 1)),
        Some(t) => {
            let parts: Vec<&str> = t.split(':').collect();
            if parts.len() == 2 {
                let offset = parts[0].parse::<usize>().map_err(|_| {
                    CoreError::new(ErrorCode::ValidationError, "invalid page_token offset")
                })?;
                let page_num = parts[1].parse::<u32>().map_err(|_| {
                    CoreError::new(ErrorCode::ValidationError, "invalid page_token page number")
                })?;
                Ok((offset, page_num))
            } else {
                Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("malformed page_token: {t}"),
                ))
            }
        }
    }
}

fn paginate_slice<T: Clone>(
    all: &[T],
    offset: usize,
    page_size: usize,
    page_number: u32,
) -> PaginatedResponse<T> {
    if offset >= all.len() {
        return PaginatedResponse {
            items: Vec::new(),
            next_page_token: None,
            page_number,
        };
    }
    let end = (offset + page_size).min(all.len());
    let next_page_token = if end < all.len() {
        Some(format!("{end}:{}", page_number + 1))
    } else {
        None
    };
    PaginatedResponse {
        items: all[offset..end].to_vec(),
        next_page_token,
        page_number,
    }
}

#[async_trait]
impl StsClient for SimAwsSuite {
    async fn get_caller_identity(&self, ctx: &CloudCallContext) -> CoreResult<CallerIdentityInfo> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "sts",
            "GetCallerIdentity",
            ctx,
            &ctx.aws_account_id.0,
            None,
            now,
        )?;
        st.push_call(
            "sts",
            "GetCallerIdentity",
            ctx,
            &ctx.aws_account_id.0,
            None,
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(CallerIdentityInfo {
            aws_account_id: ctx.aws_account_id.clone(),
            arn: format!("arn:aws:iam::{}:user/sim-caller", ctx.aws_account_id),
            user_id: "AIDASIMCALLER".to_string(),
        })
    }

    async fn assume_role(
        &self,
        ctx: &CloudCallContext,
        role_arn: &str,
        external_id: Option<&str>,
        session_name: &str,
        duration_seconds: i32,
        inline_policy: Option<&str>,
    ) -> CoreResult<AssumedRoleSession> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("sts", "AssumeRole", ctx, role_arn, None, now)?;

        if let Err(err) = validate_assume_role_duration_seconds(duration_seconds) {
            st.push_call(
                "sts",
                "AssumeRole",
                ctx,
                role_arn,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(err);
        }
        if let Some(policy) = inline_policy {
            if policy.len() > 2048 {
                st.push_call(
                    "sts",
                    "AssumeRole",
                    ctx,
                    role_arn,
                    None,
                    now,
                    RecordedCallOutcome::Error,
                );
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "inline session policy exceeds 2048 characters",
                ));
            }
        }
        if let Some(cfg) = st.roles.get(role_arn).cloned() {
            if !cfg.allowed {
                st.push_call(
                    "sts",
                    "AssumeRole",
                    ctx,
                    role_arn,
                    None,
                    now,
                    RecordedCallOutcome::AccessDenied,
                );
                return Err(CoreError::new(
                    ErrorCode::ProviderAccessDenied,
                    format!("AssumeRole denied for {role_arn}"),
                ));
            }
            if let Some(expected_ext) = cfg.expected_external_id {
                if external_id != Some(expected_ext.as_str()) {
                    st.push_call(
                        "sts",
                        "AssumeRole",
                        ctx,
                        role_arn,
                        None,
                        now,
                        RecordedCallOutcome::AccessDenied,
                    );
                    return Err(CoreError::new(
                        ErrorCode::ProviderAccessDenied,
                        "ExternalId mismatch on sts:AssumeRole",
                    ));
                }
            }
        }

        let expiration = now + Duration::seconds(i64::from(duration_seconds));
        let access_key_id = format!("ASIASIM{:09}", st.next_seq + 1);
        st.issued_sessions.push(SimAssumedSessionRecord {
            role_arn: role_arn.to_string(),
            session_name: session_name.to_string(),
            access_key_id: access_key_id.clone(),
            issued_at: now,
            expires_at: expiration,
        });
        st.push_call(
            "sts",
            "AssumeRole",
            ctx,
            role_arn,
            None,
            now,
            RecordedCallOutcome::Succeeded,
        );

        Ok(AssumedRoleSession {
            access_key_id,
            secret_access_key: Zeroizing::new("sim-sts-secret-key".to_string()),
            session_token: Zeroizing::new(format!("sim-session-token-{session_name}")),
            expiration,
            assumed_role_arn: format!("{role_arn}/{session_name}"),
        })
    }
}

#[async_trait]
impl LightsailClient for SimAwsSuite {
    async fn get_regions(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailRegionInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("lightsail", "GetRegions", ctx, "*", None, now)?;
        let regions = st.regions.clone();
        st.push_call(
            "lightsail",
            "GetRegions",
            ctx,
            "*",
            None,
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(regions)
    }

    async fn get_bundles(&self, ctx: &CloudCallContext) -> CoreResult<Vec<LightsailBundleInfo>> {
        let mut acc = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let page = self.get_bundles_paginated(ctx, token.as_deref()).await?;
            acc.extend(page.items);
            match page.next_page_token {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        Ok(acc)
    }

    async fn get_blueprints(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>> {
        let mut acc = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let page = self.get_blueprints_paginated(ctx, token.as_deref()).await?;
            acc.extend(page.items);
            match page.next_page_token {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        Ok(acc)
    }

    async fn get_instances(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailInstanceInfo>> {
        let mut acc = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let page = self.get_instances_paginated(ctx, token.as_deref()).await?;
            acc.extend(page.items);
            match page.next_page_token {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        Ok(acc)
    }

    async fn get_instance(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("lightsail", "GetInstance", ctx, name, None, now)?;
        let res = st
            .instances
            .get(&(
                ctx.aws_account_id.0.clone(),
                ctx.region.clone(),
                name.to_string(),
            ))
            .map(|e| e.info.clone());
        st.push_call(
            "lightsail",
            "GetInstance",
            ctx,
            name,
            None,
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(res)
    }

    async fn get_instance_state(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<InstancePowerState> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("lightsail", "GetInstanceState", ctx, name, None, now)?;
        let state = st
            .instances
            .get(&(
                ctx.aws_account_id.0.clone(),
                ctx.region.clone(),
                name.to_string(),
            ))
            .map(|e| e.info.state)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::NotFound,
                    format!("instance {name} not found in {}", ctx.region),
                )
            });
        match state {
            Ok(s) => {
                st.push_call(
                    "lightsail",
                    "GetInstanceState",
                    ctx,
                    name,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok(s)
            }
            Err(e) => {
                st.push_call(
                    "lightsail",
                    "GetInstanceState",
                    ctx,
                    name,
                    None,
                    now,
                    RecordedCallOutcome::Error,
                );
                Err(e)
            }
        }
    }

    async fn get_instance_port_states(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Vec<LightsailPortInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("lightsail", "GetInstancePortStates", ctx, name, None, now)?;
        let ports = st
            .instances
            .get(&(
                ctx.aws_account_id.0.clone(),
                ctx.region.clone(),
                name.to_string(),
            ))
            .map(|e| e.ports.clone())
            .ok_or_else(|| {
                CoreError::new(ErrorCode::NotFound, format!("instance {name} not found"))
            });
        match ports {
            Ok(p) => {
                st.push_call(
                    "lightsail",
                    "GetInstancePortStates",
                    ctx,
                    name,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok(p)
            }
            Err(e) => {
                st.push_call(
                    "lightsail",
                    "GetInstancePortStates",
                    ctx,
                    name,
                    None,
                    now,
                    RecordedCallOutcome::Error,
                );
                Err(e)
            }
        }
    }

    async fn get_instance_metric_data(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        metric_name: &str,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        period_seconds: i32,
    ) -> CoreResult<Vec<LightsailMetricDatapoint>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let target = format!("{instance_name}:{metric_name}");
        st.check_pre_commit(
            "lightsail",
            "GetInstanceMetricData",
            ctx,
            &target,
            None,
            now,
        )?;

        if !st.instances.contains_key(&(
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            instance_name.to_string(),
        )) {
            st.push_call(
                "lightsail",
                "GetInstanceMetricData",
                ctx,
                &target,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("instance {instance_name} not found"),
            ));
        }

        let period = i64::from(period_seconds.max(60));
        let mode = st
            .metric_modes
            .get(&(
                ctx.aws_account_id.0.clone(),
                ctx.region.clone(),
                instance_name.to_string(),
                metric_name.to_string(),
            ))
            .cloned()
            .unwrap_or(MetricSeriesMode::Normal {
                bytes_per_bucket: 1_000_000.0,
            });

        let points = generate_metric_datapoints(start_time, end_time, period, &mode);
        st.push_call(
            "lightsail",
            "GetInstanceMetricData",
            ctx,
            &target,
            None,
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(points)
    }

    async fn get_operations_for_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "lightsail",
            "GetOperationsForResource",
            ctx,
            resource_name,
            None,
            now,
        )?;
        let mut ops: Vec<LightsailOperationInfo> = st
            .operations
            .iter()
            .filter(|((acc, reg, _), op)| {
                acc == &ctx.aws_account_id.0
                    && reg == &ctx.region
                    && op.resource_name == resource_name
            })
            .map(|(_, op)| op.clone())
            .collect();
        ops.sort_by_key(|o| o.created_at);
        st.push_call(
            "lightsail",
            "GetOperationsForResource",
            ctx,
            resource_name,
            None,
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(ops)
    }

    async fn get_operation(
        &self,
        ctx: &CloudCallContext,
        operation_id: &str,
    ) -> CoreResult<LightsailOperationInfo> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("lightsail", "GetOperation", ctx, operation_id, None, now)?;
        let op = st
            .operations
            .get(&(
                ctx.aws_account_id.0.clone(),
                ctx.region.clone(),
                operation_id.to_string(),
            ))
            .cloned()
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::NotFound,
                    format!("operation {operation_id} not found"),
                )
            });
        match op {
            Ok(info) => {
                st.push_call(
                    "lightsail",
                    "GetOperation",
                    ctx,
                    operation_id,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok(info)
            }
            Err(e) => {
                st.push_call(
                    "lightsail",
                    "GetOperation",
                    ctx,
                    operation_id,
                    None,
                    now,
                    RecordedCallOutcome::Error,
                );
                Err(e)
            }
        }
    }

    async fn get_instance_access_details(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        protocol: &str,
    ) -> CoreResult<LightsailAccessDetails> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "lightsail",
            "GetInstanceAccessDetails",
            ctx,
            instance_name,
            None,
            now,
        )?;
        let pending_mins = st.pending_windows_password_age_minutes;
        let entry = st
            .instances
            .get(&(
                ctx.aws_account_id.0.clone(),
                ctx.region.clone(),
                instance_name.to_string(),
            ))
            .cloned()
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::NotFound,
                    format!("instance {instance_name} not found"),
                )
            });

        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                st.push_call(
                    "lightsail",
                    "GetInstanceAccessDetails",
                    ctx,
                    instance_name,
                    None,
                    now,
                    RecordedCallOutcome::Error,
                );
                return Err(e);
            }
        };

        let details = if protocol.eq_ignore_ascii_case("rdp") {
            let mode = entry.windows_access_override.unwrap_or_else(|| {
                let kp = entry
                    .key_pair_name
                    .clone()
                    .unwrap_or_else(|| "LightsailDefaultKeyPair".to_string());
                if pending_mins > 0
                    && (now - entry.info.created_at) < Duration::minutes(pending_mins)
                {
                    WindowsAccessMode::PendingPassword
                } else if kp == "LightsailDefaultKeyPair" {
                    WindowsAccessMode::DefaultKeyPair {
                        password: format!("WinSim!{}", instance_name),
                    }
                } else {
                    WindowsAccessMode::CustomKeyPair {
                        key_pair_name: kp,
                        ciphertext: format!("RSA_CIPHERTEXT_FOR_{instance_name}"),
                    }
                }
            });

            match mode {
                WindowsAccessMode::PendingPassword => LightsailAccessDetails {
                    protocol: "rdp".to_string(),
                    username: Some("Administrator".to_string()),
                    ip_address: entry.info.public_ipv4,
                    private_key: None,
                    cert_key: None,
                    password: Some(Zeroizing::new(String::new())),
                    password_ciphertext: Some(String::new()),
                    key_pair_name: entry.key_pair_name.clone(),
                    expires_at: None,
                },
                WindowsAccessMode::DefaultKeyPair { password } => LightsailAccessDetails {
                    protocol: "rdp".to_string(),
                    username: Some("Administrator".to_string()),
                    ip_address: entry.info.public_ipv4,
                    private_key: None,
                    cert_key: None,
                    password: Some(Zeroizing::new(password)),
                    password_ciphertext: Some(format!("DEFAULT_CIPHERTEXT_{instance_name}")),
                    key_pair_name: Some("LightsailDefaultKeyPair".to_string()),
                    expires_at: None,
                },
                WindowsAccessMode::CustomKeyPair {
                    key_pair_name,
                    ciphertext,
                } => LightsailAccessDetails {
                    protocol: "rdp".to_string(),
                    username: Some("Administrator".to_string()),
                    ip_address: entry.info.public_ipv4,
                    private_key: None,
                    cert_key: None,
                    password: None,
                    password_ciphertext: Some(ciphertext),
                    key_pair_name: Some(key_pair_name),
                    expires_at: None,
                },
            }
        } else {
            LightsailAccessDetails {
                protocol: "ssh".to_string(),
                username: Some("ubuntu".to_string()),
                ip_address: entry.info.public_ipv4,
                private_key: Some(Zeroizing::new(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\nSIMULATED-EPHEMERAL-KEY\n-----END OPENSSH PRIVATE KEY-----\n".to_string(),
                )),
                cert_key: Some("ssh-rsa-cert-v01@openssh.com SIMULATED-CERT".to_string()),
                password: None,
                password_ciphertext: None,
                key_pair_name: entry.key_pair_name,
                expires_at: Some(now + Duration::minutes(15)),
            }
        };

        st.push_call(
            "lightsail",
            "GetInstanceAccessDetails",
            ctx,
            instance_name,
            None,
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(details)
    }

    async fn create_instances(
        &self,
        ctx: &CloudCallContext,
        spec: &CreateLightsailInstanceSpec,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "lightsail",
            "CreateInstances",
            ctx,
            &spec.instance_name,
            None,
            now,
        )?;

        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            spec.instance_name.clone(),
        );
        if st.instances.contains_key(&key) {
            st.push_call(
                "lightsail",
                "CreateInstances",
                ctx,
                &spec.instance_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!("instance {} already exists", spec.instance_name),
            ));
        }

        let bundle = st
            .bundles_by_region
            .get(&ctx.region)
            .and_then(|bs| bs.iter().find(|b| b.bundle_id == spec.bundle_id))
            .cloned()
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("unknown bundle {} in {}", spec.bundle_id, ctx.region),
                )
            })?;

        let blueprint = st
            .blueprints_by_region
            .get(&ctx.region)
            .and_then(|bps| bps.iter().find(|b| b.blueprint_id == spec.blueprint_id))
            .cloned()
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("unknown blueprint {} in {}", spec.blueprint_id, ctx.region),
                )
            })?;

        let platform_str = match blueprint.platform {
            InstancePlatform::Linux => "LINUX_UNIX",
            InstancePlatform::Windows => "WINDOWS",
        };
        if !bundle.supported_platforms.iter().any(|p| p == platform_str) {
            st.push_call(
                "lightsail",
                "CreateInstances",
                ctx,
                &spec.instance_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "bundle {} does not support platform {platform_str}",
                    spec.bundle_id
                ),
            ));
        }
        if bundle.power < blueprint.min_power {
            st.push_call(
                "lightsail",
                "CreateInstances",
                ctx,
                &spec.instance_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "bundle {} power {} < blueprint minPower {}",
                    spec.bundle_id, bundle.power, blueprint.min_power
                ),
            ));
        }

        let effective_ip_type = if bundle.public_ipv4_count == 0 {
            IpAddressType::Ipv6
        } else {
            spec.ip_address_type
        };
        let public_ipv4 = match effective_ip_type {
            IpAddressType::Dualstack | IpAddressType::Ipv4 => Some(st.alloc_ipv4()),
            IpAddressType::Ipv6 => None,
        };
        let private_ipv4 = Some(st.alloc_private_ipv4());
        let ipv6_addresses = match effective_ip_type {
            IpAddressType::Dualstack | IpAddressType::Ipv6 => vec![st.alloc_ipv6()],
            IpAddressType::Ipv4 => Vec::new(),
        };

        let arn = format!(
            "arn:aws:lightsail:{}:{}:Instance/{}",
            ctx.region, ctx.aws_account_id, spec.instance_name
        );
        let info = LightsailInstanceInfo {
            name: spec.instance_name.clone(),
            arn,
            created_at: now,
            region: ctx.region.clone(),
            availability_zone: spec.availability_zone.clone(),
            blueprint_id: spec.blueprint_id.clone(),
            bundle_id: spec.bundle_id.clone(),
            state: InstancePowerState::Running,
            ip_address_type: effective_ip_type,
            public_ipv4,
            private_ipv4,
            ipv6_addresses,
            is_static_ip: false,
            monthly_transfer_gb: Some(bundle.transfer_per_month_gb),
            tags: spec.tags.clone(),
        };
        let ports = default_ports_for_blueprint(&spec.blueprint_id);
        st.instances.insert(
            key,
            AccountRegionInstance {
                info,
                ports,
                key_pair_name: spec.key_pair_name.clone(),
                sticky_dynamic_ip: false,
                windows_access_override: None,
            },
        );

        let op = st.record_operation(ctx, "CreateInstances", &spec.instance_name, now);
        st.finish_call_with_post_commit(
            "lightsail",
            "CreateInstances",
            ctx,
            &spec.instance_name,
            None,
            now,
        )?;
        Ok(vec![op])
    }

    async fn delete_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        _force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("lightsail", "DeleteInstance", ctx, instance_name, None, now)?;

        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            instance_name.to_string(),
        );
        if st.instances.remove(&key).is_none() {
            st.push_call(
                "lightsail",
                "DeleteInstance",
                ctx,
                instance_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("instance {instance_name} not found"),
            ));
        }

        for ((acc, reg, _), sip) in st.static_ips.iter_mut() {
            if acc == &ctx.aws_account_id.0
                && reg == &ctx.region
                && sip.attached_to.as_deref() == Some(instance_name)
            {
                sip.attached_to = None;
            }
        }

        let op = st.record_operation(ctx, "DeleteInstance", instance_name, now);
        st.finish_call_with_post_commit(
            "lightsail",
            "DeleteInstance",
            ctx,
            instance_name,
            None,
            now,
        )?;
        Ok(vec![op])
    }

    async fn start_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("lightsail", "StartInstance", ctx, instance_name, None, now)?;

        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            instance_name.to_string(),
        );
        let Some(existing) = st.instances.get(&key).cloned() else {
            st.push_call(
                "lightsail",
                "StartInstance",
                ctx,
                instance_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("instance {instance_name} not found"),
            ));
        };

        let new_dyn_ip = if !existing.info.is_static_ip
            && existing.info.ip_address_type != IpAddressType::Ipv6
        {
            if existing.sticky_dynamic_ip && existing.info.public_ipv4.is_some() {
                existing.info.public_ipv4
            } else {
                Some(st.alloc_ipv4())
            }
        } else {
            existing.info.public_ipv4
        };

        if let Some(entry) = st.instances.get_mut(&key) {
            entry.info.state = InstancePowerState::Running;
            entry.info.public_ipv4 = new_dyn_ip;
        }

        let op = st.record_operation(ctx, "StartInstance", instance_name, now);
        st.finish_call_with_post_commit(
            "lightsail",
            "StartInstance",
            ctx,
            instance_name,
            None,
            now,
        )?;
        Ok(vec![op])
    }

    async fn stop_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("lightsail", "StopInstance", ctx, instance_name, None, now)?;

        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            instance_name.to_string(),
        );
        let Some(entry) = st.instances.get_mut(&key) else {
            st.push_call(
                "lightsail",
                "StopInstance",
                ctx,
                instance_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("instance {instance_name} not found"),
            ));
        };

        entry.info.state = InstancePowerState::Stopped;
        if !entry.info.is_static_ip && !entry.sticky_dynamic_ip {
            entry.info.public_ipv4 = None;
        }

        let op = st.record_operation(ctx, "StopInstance", instance_name, now);
        st.finish_call_with_post_commit(
            "lightsail",
            "StopInstance",
            ctx,
            instance_name,
            None,
            now,
        )?;
        Ok(vec![op])
    }

    async fn reboot_instance(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("lightsail", "RebootInstance", ctx, instance_name, None, now)?;

        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            instance_name.to_string(),
        );
        let Some(entry) = st.instances.get_mut(&key) else {
            st.push_call(
                "lightsail",
                "RebootInstance",
                ctx,
                instance_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("instance {instance_name} not found"),
            ));
        };

        if entry.info.state != InstancePowerState::Running {
            st.push_call(
                "lightsail",
                "RebootInstance",
                ctx,
                instance_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!("instance {instance_name} is not running"),
            ));
        }

        let op = st.record_operation(ctx, "RebootInstance", instance_name, now);
        st.finish_call_with_post_commit(
            "lightsail",
            "RebootInstance",
            ctx,
            instance_name,
            None,
            now,
        )?;
        Ok(vec![op])
    }

    async fn set_ip_address_type(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        ip_address_type: IpAddressType,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "lightsail",
            "SetIpAddressType",
            ctx,
            resource_name,
            None,
            now,
        )?;

        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            resource_name.to_string(),
        );
        let Some(existing) = st.instances.get(&key).cloned() else {
            st.push_call(
                "lightsail",
                "SetIpAddressType",
                ctx,
                resource_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("instance {resource_name} not found"),
            ));
        };

        let new_v4 = match ip_address_type {
            IpAddressType::Dualstack | IpAddressType::Ipv4 => {
                if existing.info.public_ipv4.is_some() {
                    existing.info.public_ipv4
                } else if existing.info.state == InstancePowerState::Running {
                    Some(st.alloc_ipv4())
                } else {
                    None
                }
            }
            IpAddressType::Ipv6 => None,
        };
        let new_v6 = match ip_address_type {
            IpAddressType::Dualstack | IpAddressType::Ipv6 => {
                if existing.info.ipv6_addresses.is_empty() {
                    vec![st.alloc_ipv6()]
                } else {
                    existing.info.ipv6_addresses
                }
            }
            IpAddressType::Ipv4 => Vec::new(),
        };

        if let Some(entry) = st.instances.get_mut(&key) {
            entry.info.ip_address_type = ip_address_type;
            entry.info.public_ipv4 = new_v4;
            entry.info.ipv6_addresses = new_v6;
        }

        let op = st.record_operation(ctx, "SetIpAddressType", resource_name, now);
        st.finish_call_with_post_commit(
            "lightsail",
            "SetIpAddressType",
            ctx,
            resource_name,
            None,
            now,
        )?;
        Ok(vec![op])
    }

    async fn put_instance_public_ports(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        ports: &[LightsailPortInfo],
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "lightsail",
            "PutInstancePublicPorts",
            ctx,
            instance_name,
            None,
            now,
        )?;

        if ports.len() > 60 {
            st.push_call(
                "lightsail",
                "PutInstancePublicPorts",
                ctx,
                instance_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::QuotaExceeded,
                "Lightsail firewall allows at most 60 public port rules",
            ));
        }

        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            instance_name.to_string(),
        );
        let Some(entry) = st.instances.get_mut(&key) else {
            st.push_call(
                "lightsail",
                "PutInstancePublicPorts",
                ctx,
                instance_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("instance {instance_name} not found"),
            ));
        };
        entry.ports = ports.to_vec();

        let op = st.record_operation(ctx, "PutInstancePublicPorts", instance_name, now);
        st.finish_call_with_post_commit(
            "lightsail",
            "PutInstancePublicPorts",
            ctx,
            instance_name,
            None,
            now,
        )?;
        Ok(vec![op])
    }

    async fn allocate_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "lightsail",
            "AllocateStaticIp",
            ctx,
            static_ip_name,
            None,
            now,
        )?;

        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            static_ip_name.to_string(),
        );
        if st.static_ips.contains_key(&key) {
            st.push_call(
                "lightsail",
                "AllocateStaticIp",
                ctx,
                static_ip_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!("static ip {static_ip_name} already exists"),
            ));
        }

        let current_count = st
            .static_ips
            .keys()
            .filter(|(acc, reg, _)| acc == &ctx.aws_account_id.0 && reg == &ctx.region)
            .count();
        if current_count >= st.static_ip_quota_per_region {
            st.push_call(
                "lightsail",
                "AllocateStaticIp",
                ctx,
                static_ip_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::QuotaExceeded,
                "Lightsail static IP regional quota exceeded",
            ));
        }

        let ip_addr = st.alloc_ipv4();
        let sip = SimStaticIp {
            name: static_ip_name.to_string(),
            arn: format!(
                "arn:aws:lightsail:{}:{}:StaticIp/{static_ip_name}",
                ctx.region, ctx.aws_account_id
            ),
            region: ctx.region.clone(),
            ip_address: ip_addr,
            attached_to: None,
            tags: BTreeMap::new(),
        };
        st.static_ips.insert(key, sip);

        let op = st.record_operation(ctx, "AllocateStaticIp", static_ip_name, now);
        st.finish_call_with_post_commit(
            "lightsail",
            "AllocateStaticIp",
            ctx,
            static_ip_name,
            None,
            now,
        )?;
        Ok(vec![op])
    }

    async fn attach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
        instance_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let target = format!("{static_ip_name}->{instance_name}");
        st.check_pre_commit("lightsail", "AttachStaticIp", ctx, &target, None, now)?;

        let sip_key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            static_ip_name.to_string(),
        );
        let inst_key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            instance_name.to_string(),
        );

        let Some(sip) = st.static_ips.get(&sip_key).cloned() else {
            st.push_call(
                "lightsail",
                "AttachStaticIp",
                ctx,
                &target,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("static ip {static_ip_name} not found"),
            ));
        };
        if !st.instances.contains_key(&inst_key) {
            st.push_call(
                "lightsail",
                "AttachStaticIp",
                ctx,
                &target,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("instance {instance_name} not found"),
            ));
        }

        if let Some(prev_inst) = &sip.attached_to {
            if let Some(prev) = st.instances.get_mut(&(
                ctx.aws_account_id.0.clone(),
                ctx.region.clone(),
                prev_inst.clone(),
            )) {
                prev.info.is_static_ip = false;
            }
        }
        if let Some(sip_mut) = st.static_ips.get_mut(&sip_key) {
            sip_mut.attached_to = Some(instance_name.to_string());
        }
        if let Some(inst_mut) = st.instances.get_mut(&inst_key) {
            inst_mut.info.is_static_ip = true;
            inst_mut.info.public_ipv4 = Some(sip.ip_address);
        }

        let op = st.record_operation(ctx, "AttachStaticIp", static_ip_name, now);
        st.finish_call_with_post_commit("lightsail", "AttachStaticIp", ctx, &target, None, now)?;
        Ok(vec![op])
    }

    async fn detach_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "lightsail",
            "DetachStaticIp",
            ctx,
            static_ip_name,
            None,
            now,
        )?;

        let sip_key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            static_ip_name.to_string(),
        );
        let Some(sip) = st.static_ips.get(&sip_key).cloned() else {
            st.push_call(
                "lightsail",
                "DetachStaticIp",
                ctx,
                static_ip_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("static ip {static_ip_name} not found"),
            ));
        };

        let new_dyn = st.alloc_ipv4();
        if let Some(attached_name) = sip.attached_to {
            if let Some(inst) = st.instances.get_mut(&(
                ctx.aws_account_id.0.clone(),
                ctx.region.clone(),
                attached_name,
            )) {
                inst.info.is_static_ip = false;
                inst.info.public_ipv4 = if inst.info.state == InstancePowerState::Running
                    && inst.info.ip_address_type != IpAddressType::Ipv6
                {
                    Some(new_dyn)
                } else {
                    None
                };
            }
        }
        if let Some(sip_mut) = st.static_ips.get_mut(&sip_key) {
            sip_mut.attached_to = None;
        }

        let op = st.record_operation(ctx, "DetachStaticIp", static_ip_name, now);
        st.finish_call_with_post_commit(
            "lightsail",
            "DetachStaticIp",
            ctx,
            static_ip_name,
            None,
            now,
        )?;
        Ok(vec![op])
    }

    async fn release_static_ip(
        &self,
        ctx: &CloudCallContext,
        static_ip_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "lightsail",
            "ReleaseStaticIp",
            ctx,
            static_ip_name,
            None,
            now,
        )?;

        let sip_key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            static_ip_name.to_string(),
        );
        let Some(sip) = st.static_ips.get(&sip_key).cloned() else {
            st.push_call(
                "lightsail",
                "ReleaseStaticIp",
                ctx,
                static_ip_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("static ip {static_ip_name} not found"),
            ));
        };
        if sip.attached_to.is_some() {
            st.push_call(
                "lightsail",
                "ReleaseStaticIp",
                ctx,
                static_ip_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!("static ip {static_ip_name} is still attached; detach first"),
            ));
        }

        st.static_ips.remove(&sip_key);
        let op = st.record_operation(ctx, "ReleaseStaticIp", static_ip_name, now);
        st.finish_call_with_post_commit(
            "lightsail",
            "ReleaseStaticIp",
            ctx,
            static_ip_name,
            None,
            now,
        )?;
        Ok(vec![op])
    }

    async fn create_key_pair(
        &self,
        ctx: &CloudCallContext,
        key_pair_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<(String, Option<Zeroizing<String>>)> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("lightsail", "CreateKeyPair", ctx, key_pair_name, None, now)?;

        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            key_pair_name.to_string(),
        );
        if st.key_pairs.contains_key(&key) {
            st.push_call(
                "lightsail",
                "CreateKeyPair",
                ctx,
                key_pair_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!("key pair {key_pair_name} already exists"),
            ));
        }

        let fingerprint = format!("SHA256:sim-fp-{key_pair_name}");
        st.key_pairs
            .insert(key, (fingerprint.clone(), tags.clone()));
        let priv_pem = Zeroizing::new(format!(
            "-----BEGIN RSA PRIVATE KEY-----\nSIMULATED-KEY-{key_pair_name}\n-----END RSA PRIVATE KEY-----\n"
        ));
        st.finish_call_with_post_commit(
            "lightsail",
            "CreateKeyPair",
            ctx,
            key_pair_name,
            None,
            now,
        )?;
        Ok((fingerprint, Some(priv_pem)))
    }

    async fn delete_key_pair(&self, ctx: &CloudCallContext, key_pair_name: &str) -> CoreResult<()> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("lightsail", "DeleteKeyPair", ctx, key_pair_name, None, now)?;
        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            key_pair_name.to_string(),
        );
        if st.key_pairs.remove(&key).is_none() {
            st.push_call(
                "lightsail",
                "DeleteKeyPair",
                ctx,
                key_pair_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("key pair {key_pair_name} not found"),
            ));
        }
        st.finish_call_with_post_commit("lightsail", "DeleteKeyPair", ctx, key_pair_name, None, now)
    }

    async fn create_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        snapshot_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "lightsail",
            "CreateInstanceSnapshot",
            ctx,
            snapshot_name,
            None,
            now,
        )?;

        let inst_key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            instance_name.to_string(),
        );
        if !st.instances.contains_key(&inst_key) {
            st.push_call(
                "lightsail",
                "CreateInstanceSnapshot",
                ctx,
                snapshot_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("instance {instance_name} not found"),
            ));
        }

        let snap_key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            snapshot_name.to_string(),
        );
        if st.snapshots.contains_key(&snap_key) {
            st.push_call(
                "lightsail",
                "CreateInstanceSnapshot",
                ctx,
                snapshot_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!("snapshot {snapshot_name} already exists"),
            ));
        }

        let snap = SimSnapshot {
            name: snapshot_name.to_string(),
            arn: format!(
                "arn:aws:lightsail:{}:{}:InstanceSnapshot/{snapshot_name}",
                ctx.region, ctx.aws_account_id
            ),
            region: ctx.region.clone(),
            source_instance_name: instance_name.to_string(),
            created_at: now,
            state: "available".to_string(),
            tags: tags.clone(),
        };
        st.snapshots.insert(snap_key, snap);
        let op = st.record_operation(ctx, "CreateInstanceSnapshot", snapshot_name, now);
        st.finish_call_with_post_commit(
            "lightsail",
            "CreateInstanceSnapshot",
            ctx,
            snapshot_name,
            None,
            now,
        )?;
        Ok(vec![op])
    }

    async fn delete_instance_snapshot(
        &self,
        ctx: &CloudCallContext,
        snapshot_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "lightsail",
            "DeleteInstanceSnapshot",
            ctx,
            snapshot_name,
            None,
            now,
        )?;
        let snap_key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            snapshot_name.to_string(),
        );
        if st.snapshots.remove(&snap_key).is_none() {
            st.push_call(
                "lightsail",
                "DeleteInstanceSnapshot",
                ctx,
                snapshot_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("snapshot {snapshot_name} not found"),
            ));
        }
        let op = st.record_operation(ctx, "DeleteInstanceSnapshot", snapshot_name, now);
        st.finish_call_with_post_commit(
            "lightsail",
            "DeleteInstanceSnapshot",
            ctx,
            snapshot_name,
            None,
            now,
        )?;
        Ok(vec![op])
    }

    async fn tag_resource(
        &self,
        ctx: &CloudCallContext,
        resource_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("lightsail", "TagResource", ctx, resource_name, None, now)?;

        let key = (
            ctx.aws_account_id.0.clone(),
            ctx.region.clone(),
            resource_name.to_string(),
        );
        let mut found = false;
        if let Some(inst) = st.instances.get_mut(&key) {
            for (k, v) in tags {
                inst.info.tags.insert(k.clone(), v.clone());
            }
            found = true;
        } else if let Some(sip) = st.static_ips.get_mut(&key) {
            for (k, v) in tags {
                sip.tags.insert(k.clone(), v.clone());
            }
            found = true;
        } else if let Some(snap) = st.snapshots.get_mut(&key) {
            for (k, v) in tags {
                snap.tags.insert(k.clone(), v.clone());
            }
            found = true;
        }

        if !found {
            st.push_call(
                "lightsail",
                "TagResource",
                ctx,
                resource_name,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("resource {resource_name} not found"),
            ));
        }

        let op = st.record_operation(ctx, "TagResource", resource_name, now);
        st.finish_call_with_post_commit("lightsail", "TagResource", ctx, resource_name, None, now)?;
        Ok(vec![op])
    }
}

#[async_trait]
impl ServiceQuotasClient for SimAwsSuite {
    async fn list_service_quotas(
        &self,
        ctx: &CloudCallContext,
        service_code: &str,
    ) -> CoreResult<Vec<ServiceQuotaItem>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "servicequotas",
            "ListServiceQuotas",
            ctx,
            service_code,
            None,
            now,
        )?;

        let mut items: Vec<ServiceQuotaItem> = st
            .service_quotas
            .iter()
            .filter(|((acc, reg, svc, _), _)| {
                acc == &ctx.aws_account_id.0 && reg == &ctx.region && svc == service_code
            })
            .map(|(_, item)| item.clone())
            .collect();

        if items.is_empty() && service_code == "lightsail" {
            items = default_lightsail_quotas();
        }

        st.push_call(
            "servicequotas",
            "ListServiceQuotas",
            ctx,
            service_code,
            None,
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(items)
    }

    async fn get_service_quota(
        &self,
        ctx: &CloudCallContext,
        service_code: &str,
        quota_code: &str,
    ) -> CoreResult<ServiceQuotaItem> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let target = format!("{service_code}:{quota_code}");
        st.check_pre_commit("servicequotas", "GetServiceQuota", ctx, &target, None, now)?;

        let found = st
            .service_quotas
            .get(&(
                ctx.aws_account_id.0.clone(),
                ctx.region.clone(),
                service_code.to_string(),
                quota_code.to_string(),
            ))
            .cloned()
            .or_else(|| {
                if service_code == "lightsail" {
                    default_lightsail_quotas()
                        .into_iter()
                        .find(|q| q.quota_code == quota_code)
                } else {
                    None
                }
            });

        match found {
            Some(item) => {
                st.push_call(
                    "servicequotas",
                    "GetServiceQuota",
                    ctx,
                    &target,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok(item)
            }
            None => {
                st.push_call(
                    "servicequotas",
                    "GetServiceQuota",
                    ctx,
                    &target,
                    None,
                    now,
                    RecordedCallOutcome::Error,
                );
                Err(CoreError::new(
                    ErrorCode::NotFound,
                    format!("quota {service_code}:{quota_code} not found"),
                ))
            }
        }
    }
}

#[async_trait]
impl Route53Client for SimAwsSuite {
    async fn list_hosted_zones(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<Route53HostedZone>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("route53", "ListHostedZones", ctx, "*", None, now)?;

        let zones: Vec<Route53HostedZone> = st
            .r53_zones
            .iter()
            .filter(|((acc, _), _)| acc == &ctx.aws_account_id.0)
            .map(|(_, z)| z.clone())
            .collect();
        st.push_call(
            "route53",
            "ListHostedZones",
            ctx,
            "*",
            None,
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(zones)
    }

    async fn list_resource_record_sets(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
    ) -> CoreResult<Vec<Route53RecordSet>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "route53",
            "ListResourceRecordSets",
            ctx,
            hosted_zone_id,
            None,
            now,
        )?;
        let key = (ctx.aws_account_id.0.clone(), hosted_zone_id.to_string());
        if !st.r53_zones.contains_key(&key) {
            st.push_call(
                "route53",
                "ListResourceRecordSets",
                ctx,
                hosted_zone_id,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("hosted zone {hosted_zone_id} not found"),
            ));
        }
        let records = st.r53_records.get(&key).cloned().unwrap_or_default();
        st.push_call(
            "route53",
            "ListResourceRecordSets",
            ctx,
            hosted_zone_id,
            None,
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(records)
    }

    async fn upsert_record_set(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
        record: &Route53RecordSet,
    ) -> CoreResult<String> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let target = format!("{hosted_zone_id}:{}", record.name);
        st.check_pre_commit(
            "route53",
            "ChangeResourceRecordSets",
            ctx,
            &target,
            None,
            now,
        )?;

        let key = (ctx.aws_account_id.0.clone(), hosted_zone_id.to_string());
        if !st.r53_zones.contains_key(&key) {
            st.push_call(
                "route53",
                "ChangeResourceRecordSets",
                ctx,
                &target,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("hosted zone {hosted_zone_id} not found"),
            ));
        }

        let recs = st.r53_records.entry(key).or_default();
        recs.retain(|r| !(r.name == record.name && r.record_type == record.record_type));
        recs.push(record.clone());

        st.next_change_id += 1;
        let change_id = format!("/change/CSIM{:08}", st.next_change_id);
        st.r53_changes.insert(
            (ctx.aws_account_id.0.clone(), change_id.clone()),
            ("PENDING".to_string(), 0),
        );

        st.finish_call_with_post_commit(
            "route53",
            "ChangeResourceRecordSets",
            ctx,
            &target,
            None,
            now,
        )?;
        Ok(change_id)
    }

    async fn delete_record_set(
        &self,
        ctx: &CloudCallContext,
        hosted_zone_id: &str,
        record: &Route53RecordSet,
    ) -> CoreResult<String> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let target = format!("{hosted_zone_id}:{}", record.name);
        st.check_pre_commit(
            "route53",
            "ChangeResourceRecordSets",
            ctx,
            &target,
            None,
            now,
        )?;

        let key = (ctx.aws_account_id.0.clone(), hosted_zone_id.to_string());
        if !st.r53_zones.contains_key(&key) {
            st.push_call(
                "route53",
                "ChangeResourceRecordSets",
                ctx,
                &target,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("hosted zone {hosted_zone_id} not found"),
            ));
        }

        if let Some(recs) = st.r53_records.get_mut(&key) {
            if record.values.is_empty() {
                recs.retain(|r| !(r.name == record.name && r.record_type == record.record_type));
            } else {
                let to_remove: BTreeSet<&str> = record.values.iter().map(String::as_str).collect();
                for r in recs.iter_mut() {
                    if r.name == record.name && r.record_type == record.record_type {
                        r.values.retain(|v| !to_remove.contains(v.as_str()));
                    }
                }
                recs.retain(|r| !r.values.is_empty());
            }
        }

        st.next_change_id += 1;
        let change_id = format!("/change/CSIM{:08}", st.next_change_id);
        st.r53_changes.insert(
            (ctx.aws_account_id.0.clone(), change_id.clone()),
            ("PENDING".to_string(), 0),
        );

        st.finish_call_with_post_commit(
            "route53",
            "ChangeResourceRecordSets",
            ctx,
            &target,
            None,
            now,
        )?;
        Ok(change_id)
    }

    async fn get_change_status(
        &self,
        ctx: &CloudCallContext,
        change_id: &str,
    ) -> CoreResult<String> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit("route53", "GetChange", ctx, change_id, None, now)?;

        let key = (ctx.aws_account_id.0.clone(), change_id.to_string());
        let Some((status, polls)) = st.r53_changes.get_mut(&key) else {
            st.push_call(
                "route53",
                "GetChange",
                ctx,
                change_id,
                None,
                now,
                RecordedCallOutcome::Error,
            );
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("change {change_id} not found"),
            ));
        };
        *polls += 1;
        if *polls >= 2 {
            *status = "INSYNC".to_string();
        }
        let result = status.clone();
        st.push_call(
            "route53",
            "GetChange",
            ctx,
            change_id,
            None,
            now,
            RecordedCallOutcome::Succeeded,
        );
        Ok(result)
    }
}

#[async_trait]
impl CostExplorerClient for SimAwsSuite {
    async fn get_cost_and_usage(
        &self,
        ctx: &CloudCallContext,
        start: NaiveDate,
        end: NaiveDate,
        granularity: &str,
    ) -> CoreResult<Vec<CostQueryRow>> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let target = format!("{start}..{end}:{granularity}");
        st.check_pre_commit("ce", "GetCostAndUsage", ctx, &target, Some(1), now)?;

        let mode = st
            .cost_modes
            .get(&ctx.aws_account_id.0)
            .cloned()
            .unwrap_or(CostSimulatorMode::Empty);
        match mode {
            CostSimulatorMode::Available { rows, .. } | CostSimulatorMode::Delayed { rows, .. } => {
                let filtered: Vec<CostQueryRow> = rows
                    .into_iter()
                    .filter(|r| r.period_start >= start && r.period_end <= end)
                    .collect();
                st.push_call(
                    "ce",
                    "GetCostAndUsage",
                    ctx,
                    &target,
                    Some(1),
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok(filtered)
            }
            CostSimulatorMode::Empty => {
                st.push_call(
                    "ce",
                    "GetCostAndUsage",
                    ctx,
                    &target,
                    Some(1),
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok(Vec::new())
            }
            CostSimulatorMode::Unavailable => {
                st.push_call(
                    "ce",
                    "GetCostAndUsage",
                    ctx,
                    &target,
                    Some(1),
                    now,
                    RecordedCallOutcome::Timeout,
                );
                Err(CoreError::new(
                    ErrorCode::ProviderTimeout,
                    "Cost Explorer temporarily unavailable",
                ))
            }
            CostSimulatorMode::PermissionDenied => {
                st.push_call(
                    "ce",
                    "GetCostAndUsage",
                    ctx,
                    &target,
                    Some(1),
                    now,
                    RecordedCallOutcome::AccessDenied,
                );
                Err(CoreError::new(
                    ErrorCode::ProviderAccessDenied,
                    "AccessDenied on ce:GetCostAndUsage",
                ))
            }
        }
    }

    async fn get_cost_forecast(
        &self,
        ctx: &CloudCallContext,
        start: NaiveDate,
        end: NaiveDate,
    ) -> CoreResult<(Option<Money>, CostDataStatus)> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        let target = format!("{start}..{end}");
        st.check_pre_commit("ce", "GetCostForecast", ctx, &target, None, now)?;

        let mode = st
            .cost_modes
            .get(&ctx.aws_account_id.0)
            .cloned()
            .unwrap_or(CostSimulatorMode::Empty);
        match mode {
            CostSimulatorMode::Available { forecast, .. } => {
                st.push_call(
                    "ce",
                    "GetCostForecast",
                    ctx,
                    &target,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok((forecast, CostDataStatus::Available))
            }
            CostSimulatorMode::Delayed { forecast, .. } => {
                st.push_call(
                    "ce",
                    "GetCostForecast",
                    ctx,
                    &target,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok((forecast, CostDataStatus::Delayed))
            }
            CostSimulatorMode::Empty => {
                st.push_call(
                    "ce",
                    "GetCostForecast",
                    ctx,
                    &target,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok((None, CostDataStatus::Empty))
            }
            CostSimulatorMode::Unavailable => {
                st.push_call(
                    "ce",
                    "GetCostForecast",
                    ctx,
                    &target,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok((None, CostDataStatus::Unavailable))
            }
            CostSimulatorMode::PermissionDenied => {
                st.push_call(
                    "ce",
                    "GetCostForecast",
                    ctx,
                    &target,
                    None,
                    now,
                    RecordedCallOutcome::AccessDenied,
                );
                Err(CoreError::new(
                    ErrorCode::ProviderAccessDenied,
                    "AccessDenied on ce:GetCostForecast",
                ))
            }
        }
    }
}

#[async_trait]
impl BillingClient for SimAwsSuite {
    async fn get_credits(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<(Vec<BillingCreditItem>, CostDataStatus)> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "billing",
            "GetCredits",
            ctx,
            &ctx.aws_account_id.0,
            None,
            now,
        )?;

        let mode = st
            .credits_modes
            .get(&ctx.aws_account_id.0)
            .cloned()
            .unwrap_or(CreditsSimulatorMode::Empty);
        match mode {
            CreditsSimulatorMode::Available(items) => {
                st.push_call(
                    "billing",
                    "GetCredits",
                    ctx,
                    &ctx.aws_account_id.0,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                let status = if items.is_empty() {
                    CostDataStatus::Empty
                } else {
                    CostDataStatus::Available
                };
                Ok((items, status))
            }
            CreditsSimulatorMode::Empty => {
                st.push_call(
                    "billing",
                    "GetCredits",
                    ctx,
                    &ctx.aws_account_id.0,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok((Vec::new(), CostDataStatus::Empty))
            }
            CreditsSimulatorMode::Unavailable => {
                st.push_call(
                    "billing",
                    "GetCredits",
                    ctx,
                    &ctx.aws_account_id.0,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok((Vec::new(), CostDataStatus::Unavailable))
            }
            CreditsSimulatorMode::PermissionDenied => {
                st.push_call(
                    "billing",
                    "GetCredits",
                    ctx,
                    &ctx.aws_account_id.0,
                    None,
                    now,
                    RecordedCallOutcome::AccessDenied,
                );
                Err(CoreError::new(
                    ErrorCode::ProviderAccessDenied,
                    "AccessDenied on billing:GetCredits",
                ))
            }
        }
    }
}

#[async_trait]
impl BudgetsClient for SimAwsSuite {
    async fn describe_budgets(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<(Vec<AwsBudgetItem>, CostDataStatus)> {
        let now = self.clock.now_utc();
        let mut st = self.state.lock().expect("aws sim mutex poisoned");
        st.check_pre_commit(
            "budgets",
            "DescribeBudgets",
            ctx,
            &ctx.aws_account_id.0,
            None,
            now,
        )?;

        let mode = st
            .budgets_modes
            .get(&ctx.aws_account_id.0)
            .cloned()
            .unwrap_or(BudgetsSimulatorMode::Empty);
        match mode {
            BudgetsSimulatorMode::Available(items) => {
                st.push_call(
                    "budgets",
                    "DescribeBudgets",
                    ctx,
                    &ctx.aws_account_id.0,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                let status = if items.is_empty() {
                    CostDataStatus::Empty
                } else {
                    CostDataStatus::Available
                };
                Ok((items, status))
            }
            BudgetsSimulatorMode::Empty => {
                st.push_call(
                    "budgets",
                    "DescribeBudgets",
                    ctx,
                    &ctx.aws_account_id.0,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok((Vec::new(), CostDataStatus::Empty))
            }
            BudgetsSimulatorMode::Unavailable => {
                st.push_call(
                    "budgets",
                    "DescribeBudgets",
                    ctx,
                    &ctx.aws_account_id.0,
                    None,
                    now,
                    RecordedCallOutcome::Succeeded,
                );
                Ok((Vec::new(), CostDataStatus::Unavailable))
            }
            BudgetsSimulatorMode::PermissionDenied => {
                st.push_call(
                    "budgets",
                    "DescribeBudgets",
                    ctx,
                    &ctx.aws_account_id.0,
                    None,
                    now,
                    RecordedCallOutcome::AccessDenied,
                );
                Err(CoreError::new(
                    ErrorCode::ProviderAccessDenied,
                    "AccessDenied on budgets:DescribeBudgets",
                ))
            }
        }
    }
}

fn generate_metric_datapoints(
    start_time: DateTime<Utc>,
    end_time: DateTime<Utc>,
    period_seconds: i64,
    mode: &MetricSeriesMode,
) -> Vec<LightsailMetricDatapoint> {
    if let MetricSeriesMode::Custom(points) = mode {
        return points.clone();
    }
    if matches!(mode, MetricSeriesMode::Missing) {
        return Vec::new();
    }

    let mut timestamps = Vec::new();
    let mut ts = start_time;
    while ts < end_time {
        timestamps.push(ts);
        ts += Duration::seconds(period_seconds);
    }

    match mode {
        MetricSeriesMode::Normal { bytes_per_bucket } => timestamps
            .into_iter()
            .map(|t| LightsailMetricDatapoint {
                timestamp: t,
                sum: Some(*bytes_per_bucket),
                unit: "Bytes".to_string(),
            })
            .collect(),
        MetricSeriesMode::Delayed {
            bytes_per_bucket,
            omit_trailing_buckets,
        } => {
            let keep = timestamps.len().saturating_sub(*omit_trailing_buckets);
            timestamps
                .into_iter()
                .take(keep)
                .map(|t| LightsailMetricDatapoint {
                    timestamp: t,
                    sum: Some(*bytes_per_bucket),
                    unit: "Bytes".to_string(),
                })
                .collect()
        }
        MetricSeriesMode::Partial {
            bytes_per_bucket,
            drop_every_nth,
        } => timestamps
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| *drop_every_nth == 0 || (idx + 1) % *drop_every_nth != 0)
            .map(|(_, t)| LightsailMetricDatapoint {
                timestamp: t,
                sum: Some(*bytes_per_bucket),
                unit: "Bytes".to_string(),
            })
            .collect(),
        MetricSeriesMode::NegativeAnomaly {
            normal_bytes,
            anomaly_value,
        } => timestamps
            .into_iter()
            .enumerate()
            .map(|(idx, t)| LightsailMetricDatapoint {
                timestamp: t,
                sum: Some(if idx == 0 {
                    *anomaly_value
                } else {
                    *normal_bytes
                }),
                unit: "Bytes".to_string(),
            })
            .collect(),
        MetricSeriesMode::Stale {
            bytes_per_bucket,
            stale_offset_seconds,
        } => timestamps
            .into_iter()
            .map(|t| LightsailMetricDatapoint {
                timestamp: t - Duration::seconds(*stale_offset_seconds),
                sum: Some(*bytes_per_bucket),
                unit: "Bytes".to_string(),
            })
            .collect(),
        MetricSeriesMode::Missing | MetricSeriesMode::Custom(_) => Vec::new(),
    }
}

fn default_regions() -> Vec<LightsailRegionInfo> {
    vec![
        LightsailRegionInfo {
            name: "us-east-1".to_string(),
            display_name: "Virginia".to_string(),
            availability_zones: vec!["us-east-1a".to_string(), "us-east-1b".to_string()],
        },
        LightsailRegionInfo {
            name: "us-west-2".to_string(),
            display_name: "Oregon".to_string(),
            availability_zones: vec!["us-west-2a".to_string(), "us-west-2b".to_string()],
        },
        LightsailRegionInfo {
            name: "ap-southeast-2".to_string(),
            display_name: "Sydney".to_string(),
            availability_zones: vec!["ap-southeast-2a".to_string()],
        },
        LightsailRegionInfo {
            name: "ap-east-1".to_string(),
            display_name: "Hong Kong".to_string(),
            availability_zones: vec!["ap-east-1a".to_string()],
        },
        LightsailRegionInfo {
            name: "eu-west-1".to_string(),
            display_name: "Ireland".to_string(),
            availability_zones: vec!["eu-west-1a".to_string()],
        },
    ]
}

fn default_bundles_for_region(region: &str) -> Vec<LightsailBundleInfo> {
    let half = cp_core::vectors::is_half_allowance_region(region);
    let scale = |gb: i32| if half { gb / 2 } else { gb };
    vec![
        LightsailBundleInfo {
            bundle_id: "nano_3_0".to_string(),
            name: "Nano".to_string(),
            cpu_count: 2,
            ram_size_gb: 0.5,
            disk_size_gb: 20,
            power: 300,
            price_usd: 5.0,
            transfer_per_month_gb: scale(1024),
            public_ipv4_count: 1,
            supported_platforms: vec!["LINUX_UNIX".to_string()],
            is_active: true,
        },
        LightsailBundleInfo {
            bundle_id: "nano_ipv6_3_0".to_string(),
            name: "Nano IPv6".to_string(),
            cpu_count: 2,
            ram_size_gb: 0.5,
            disk_size_gb: 20,
            power: 300,
            price_usd: 3.5,
            transfer_per_month_gb: scale(1024),
            public_ipv4_count: 0,
            supported_platforms: vec!["LINUX_UNIX".to_string()],
            is_active: true,
        },
        LightsailBundleInfo {
            bundle_id: "micro_3_0".to_string(),
            name: "Micro".to_string(),
            cpu_count: 2,
            ram_size_gb: 1.0,
            disk_size_gb: 40,
            power: 500,
            price_usd: 10.0,
            transfer_per_month_gb: scale(2048),
            public_ipv4_count: 1,
            supported_platforms: vec!["LINUX_UNIX".to_string()],
            is_active: true,
        },
        LightsailBundleInfo {
            bundle_id: "micro_win_3_0".to_string(),
            name: "Micro Windows".to_string(),
            cpu_count: 2,
            ram_size_gb: 1.0,
            disk_size_gb: 40,
            power: 500,
            price_usd: 12.0,
            transfer_per_month_gb: scale(2048),
            public_ipv4_count: 1,
            supported_platforms: vec!["WINDOWS".to_string()],
            is_active: true,
        },
    ]
}

fn default_blueprints() -> Vec<LightsailBlueprintInfo> {
    vec![
        LightsailBlueprintInfo {
            blueprint_id: "ubuntu_24_04".to_string(),
            name: "Ubuntu 24.04 LTS".to_string(),
            platform: InstancePlatform::Linux,
            blueprint_type: "os".to_string(),
            min_power: 0,
            is_active: true,
        },
        LightsailBlueprintInfo {
            blueprint_id: "debian_12".to_string(),
            name: "Debian 12".to_string(),
            platform: InstancePlatform::Linux,
            blueprint_type: "os".to_string(),
            min_power: 0,
            is_active: true,
        },
        LightsailBlueprintInfo {
            blueprint_id: "windows_server_2022".to_string(),
            name: "Windows Server 2022".to_string(),
            platform: InstancePlatform::Windows,
            blueprint_type: "os".to_string(),
            min_power: 500,
            is_active: true,
        },
    ]
}

fn default_ports_for_blueprint(blueprint_id: &str) -> Vec<LightsailPortInfo> {
    if blueprint_id.contains("win") {
        vec![
            LightsailPortInfo {
                protocol: "tcp".to_string(),
                from_port: 3389,
                to_port: 3389,
                cidrs: vec!["0.0.0.0/0".to_string()],
                cidr_list_aliases: Vec::new(),
            },
            LightsailPortInfo {
                protocol: "tcp".to_string(),
                from_port: 80,
                to_port: 80,
                cidrs: vec!["0.0.0.0/0".to_string()],
                cidr_list_aliases: Vec::new(),
            },
        ]
    } else {
        vec![
            LightsailPortInfo {
                protocol: "tcp".to_string(),
                from_port: 22,
                to_port: 22,
                cidrs: vec!["0.0.0.0/0".to_string()],
                cidr_list_aliases: Vec::new(),
            },
            LightsailPortInfo {
                protocol: "tcp".to_string(),
                from_port: 80,
                to_port: 80,
                cidrs: vec!["0.0.0.0/0".to_string()],
                cidr_list_aliases: Vec::new(),
            },
        ]
    }
}

fn default_lightsail_quotas() -> Vec<ServiceQuotaItem> {
    vec![
        ServiceQuotaItem {
            quota_code: "L-BBF0F260".to_string(),
            quota_name: "Static IPs per Region".to_string(),
            value: Some(5.0),
            adjustable: true,
        },
        ServiceQuotaItem {
            quota_code: "L-D8F9C32A".to_string(),
            quota_name: "Running Instances per Region".to_string(),
            value: Some(20.0),
            adjustable: true,
        },
    ]
}
