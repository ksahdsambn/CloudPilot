//! Task B04 (`CF-01`, `JOB-02`): Standard 5-field Cron validator, IANA timezone & DST
//! transition evaluator, next-5 execution preview, missed-window evaluator, and
//! deterministic crash-recovery dedup trigger key reconstruction.
//!
//! Replaces CloudFuse's fixed `UTC+8` offset model (`src/scheduler/cron.rs`) with
//! full `chrono_tz::Tz` IANA timezone evaluation:
//! - Spring-forward non-existent local times (`LocalResult::None`) are skipped.
//! - Fall-back repeated local times (`LocalResult::Ambiguous`) fire **only once**
//!   (at the earliest instant).
//! - Missed-window evaluation coalesces non-destructive actions within the default
//!   10-minute (`600s`) window into 1 execution and skips + alerts beyond the window.
//! - Destructive expiry actions (`ScheduleActionKind::ExpireDestroy`) that miss
//!   their execution window NEVER directly back-delete; they transition to
//!   `NeedsManualReview` (`DestructionState::WaitingManualVerification`) with
//!   re-notice required.

use chrono::{
    DateTime, Datelike, Duration, FixedOffset, LocalResult, NaiveDate, NaiveDateTime, TimeZone,
    Timelike, Utc,
};
use chrono_tz::Tz;
use cp_core::{
    CoreError, CoreResult, DestructionState, ErrorCode, InstanceId, ScheduleActionKind, ScheduleId,
    ScheduleKind,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

/// Default missed-window coalescing threshold in seconds (10 minutes, `JOB-02`).
pub const DEFAULT_MISFIRE_WINDOW_SECONDS: i64 = 600;

/// Maximum calendar years scanned when searching for a matching cron occurrence.
/// 400 years covers a complete Gregorian leap-year cycle (e.g. the 8-year gap
/// 2096 -> 2104 for Feb 29) while ensuring impossible dates like `0 0 31 2 *`
/// terminate quickly.
const MAX_SEARCH_YEARS: i32 = 400;

/// Contract compile check retained from Stage GA freeze.
pub fn _check_schedule_contract(_kind: ScheduleKind) {
    let _ = std::any::type_name::<cron::Schedule>();
}

/// Validate an IANA timezone name (`JOB-02`), rejecting fixed offsets like `"UTC+8"`
/// or unknown zones.
pub fn validate_iana_timezone(tz: &str) -> CoreResult<Tz> {
    cp_core::vectors::parse_iana_timezone(tz)
}

/// Parsed and validated standard 5-field Unix/Vixie Cron schedule:
/// `<minute> <hour> <day_of_month> <month> <day_of_week>`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CronSchedule {
    expression: String,
    minutes: u64,
    hours: u32,
    days_of_month: u32,
    months: u16,
    days_of_week: u8,
    dom_wildcard: bool,
    dow_wildcard: bool,
}

impl CronSchedule {
    /// Parse and validate a standard 5-field cron expression.
    pub fn parse(expression: &str) -> CoreResult<Self> {
        let trimmed = expression.trim();
        if trimmed.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "cron expression cannot be empty",
            ));
        }

        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "expected 5 cron fields (minute hour day-of-month month day-of-week), found {}",
                    fields.len()
                ),
            ));
        }

        let minutes = parse_field_mask(fields[0], 0, 59, FieldKind::Minute)?;
        let hours = parse_field_mask(fields[1], 0, 23, FieldKind::Hour)? as u32;
        let dom_wildcard = fields[2] == "*";
        let days_of_month = parse_field_mask(fields[2], 1, 31, FieldKind::DayOfMonth)? as u32;
        let months = parse_field_mask(fields[3], 1, 12, FieldKind::Month)? as u16;
        let dow_wildcard = fields[4] == "*";
        let raw_dow = parse_field_mask(fields[4], 0, 7, FieldKind::DayOfWeek)?;
        // Normalize Sunday (both 0 and 7) into bit 0 so days_of_week uses bits 0..=6.
        let mut days_of_week = (raw_dow & 0x7F) as u8;
        if (raw_dow & (1 << 7)) != 0 {
            days_of_week |= 1 << 0;
        }

        Ok(Self {
            expression: fields.join(" "),
            minutes,
            hours,
            days_of_month,
            months,
            days_of_week,
            dom_wildcard,
            dow_wildcard,
        })
    }

    /// Canonical normalized 5-field expression string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.expression
    }

    /// Returns whether the given local `(year, month, day)` matches DOM/DOW rules.
    #[must_use]
    pub fn matches_date(&self, year: i32, month: u32, day: u32) -> bool {
        let Some(date) = NaiveDate::from_ymd_opt(year, month, day) else {
            return false;
        };
        if (self.months & (1 << month)) == 0 {
            return false;
        }
        let dom_match = (self.days_of_month & (1 << day)) != 0;
        let weekday = date.weekday().num_days_from_sunday();
        let dow_match = (self.days_of_week & (1 << weekday)) != 0;

        match (self.dom_wildcard, self.dow_wildcard) {
            (true, true) => true,
            (false, true) => dom_match,
            (true, false) => dow_match,
            (false, false) => dom_match || dow_match,
        }
    }

    /// Returns up to `count` fire occurrences strictly after `after_utc` in `tz`,
    /// along with DST transition notes.
    #[must_use]
    pub fn next_occurrences_with_notes(
        &self,
        tz: Tz,
        after_utc: DateTime<Utc>,
        count: usize,
    ) -> (Vec<NextFireOccurrence>, Vec<String>) {
        if count == 0 {
            return (Vec::new(), Vec::new());
        }

        // Start 24 hours earlier in local wall-clock time to remain immune to any
        // backward offset transition, then filter strictly `utc > after_utc`.
        let search_anchor = (after_utc - Duration::hours(24))
            .with_timezone(&tz)
            .naive_local();
        let start_year = search_anchor.year();
        let start_month = search_anchor.month();
        let start_day = search_anchor.day();
        let start_hour = search_anchor.hour();
        let start_minute = search_anchor.minute();
        let max_year = start_year.saturating_add(MAX_SEARCH_YEARS);

        let mut results = Vec::with_capacity(count);
        let mut dst_notes = Vec::new();

        for year in start_year..=max_year {
            let year_at_start = year == start_year;
            let m_lo = if year_at_start { start_month } else { 1 };

            for month in m_lo..=12 {
                if (self.months & (1 << month)) == 0 {
                    continue;
                }
                let month_at_start = year_at_start && month == start_month;
                let dim = days_in_month(year, month);
                let d_lo = if month_at_start { start_day } else { 1 };

                for day in d_lo..=dim {
                    if !self.matches_date(year, month, day) {
                        continue;
                    }
                    let day_at_start = month_at_start && day == start_day;
                    let h_lo = if day_at_start { start_hour } else { 0 };

                    for hour in h_lo..=23 {
                        if (self.hours & (1 << hour)) == 0 {
                            continue;
                        }
                        let hour_at_start = day_at_start && hour == start_hour;
                        let min_lo = if hour_at_start { start_minute } else { 0 };

                        for minute in min_lo..=59 {
                            if (self.minutes & (1 << minute)) == 0 {
                                continue;
                            }
                            let Some(naive_dt) = NaiveDate::from_ymd_opt(year, month, day)
                                .and_then(|d| d.and_hms_opt(hour, minute, 0))
                            else {
                                continue;
                            };

                            match tz.from_local_datetime(&naive_dt) {
                                LocalResult::None => {
                                    if estimated_nonexistent_after(tz, naive_dt, after_utc) {
                                        dst_notes.push(format!(
                                            "skipped non-existent spring-forward local time {} in {}",
                                            naive_dt.format("%Y-%m-%d %H:%M:%S"),
                                            tz.name()
                                        ));
                                    }
                                }
                                LocalResult::Single(local_dt) => {
                                    let utc = local_dt.with_timezone(&Utc);
                                    if utc > after_utc {
                                        results.push(NextFireOccurrence::from_tz_dt(
                                            utc, local_dt, tz, false,
                                        ));
                                        if results.len() >= count {
                                            return (results, dst_notes);
                                        }
                                    }
                                }
                                LocalResult::Ambiguous(earliest, _latest) => {
                                    // Fall-back repeated local time MUST fire only once
                                    // (at the earliest instant).
                                    let utc = earliest.with_timezone(&Utc);
                                    if utc > after_utc {
                                        dst_notes.push(format!(
                                            "deduplicated ambiguous fall-back local time {} in {} to earliest instant {}",
                                            naive_dt.format("%Y-%m-%d %H:%M:%S"),
                                            tz.name(),
                                            earliest.to_rfc3339()
                                        ));
                                        results.push(NextFireOccurrence::from_tz_dt(
                                            utc, earliest, tz, true,
                                        ));
                                        if results.len() >= count {
                                            return (results, dst_notes);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        (results, dst_notes)
    }

    /// Returns the most recent occurrence at or before `at_or_before_utc` (`<= at_or_before_utc`).
    #[must_use]
    pub fn previous_occurrence(
        &self,
        tz: Tz,
        at_or_before_utc: DateTime<Utc>,
    ) -> Option<NextFireOccurrence> {
        // Start 24 hours ahead in local wall-clock time so fall-back repeated hours
        // are always visited in chronological reverse without missing an occurrence.
        let search_anchor = (at_or_before_utc + Duration::hours(24))
            .with_timezone(&tz)
            .naive_local();
        let start_year = search_anchor.year();
        let start_month = search_anchor.month();
        let start_day = search_anchor.day();
        let start_hour = search_anchor.hour();
        let start_minute = search_anchor.minute();
        let min_year = start_year.saturating_sub(MAX_SEARCH_YEARS).max(1970);

        for year in (min_year..=start_year).rev() {
            let year_at_start = year == start_year;
            let m_hi = if year_at_start { start_month } else { 12 };

            for month in (1..=m_hi).rev() {
                if (self.months & (1 << month)) == 0 {
                    continue;
                }
                let month_at_start = year_at_start && month == start_month;
                let dim = days_in_month(year, month);
                let d_hi = if month_at_start {
                    start_day.min(dim)
                } else {
                    dim
                };

                for day in (1..=d_hi).rev() {
                    if !self.matches_date(year, month, day) {
                        continue;
                    }
                    let day_at_start = month_at_start && day == start_day;
                    let h_hi = if day_at_start { start_hour } else { 23 };

                    for hour in (0..=h_hi).rev() {
                        if (self.hours & (1 << hour)) == 0 {
                            continue;
                        }
                        let hour_at_start = day_at_start && hour == start_hour;
                        let min_hi = if hour_at_start { start_minute } else { 59 };

                        for minute in (0..=min_hi).rev() {
                            if (self.minutes & (1 << minute)) == 0 {
                                continue;
                            }
                            let Some(naive_dt) = NaiveDate::from_ymd_opt(year, month, day)
                                .and_then(|d| d.and_hms_opt(hour, minute, 0))
                            else {
                                continue;
                            };

                            match tz.from_local_datetime(&naive_dt) {
                                LocalResult::None => {}
                                LocalResult::Single(local_dt) => {
                                    let utc = local_dt.with_timezone(&Utc);
                                    if utc <= at_or_before_utc {
                                        return Some(NextFireOccurrence::from_tz_dt(
                                            utc, local_dt, tz, false,
                                        ));
                                    }
                                }
                                LocalResult::Ambiguous(earliest, _latest) => {
                                    let utc = earliest.with_timezone(&Utc);
                                    if utc <= at_or_before_utc {
                                        return Some(NextFireOccurrence::from_tz_dt(
                                            utc, earliest, tz, true,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        None
    }

    /// Count how many occurrences lie in `(after_utc, up_to_utc]` (bounded to `cap`).
    #[must_use]
    pub fn count_occurrences_between(
        &self,
        tz: Tz,
        after_utc: DateTime<Utc>,
        up_to_utc: DateTime<Utc>,
        cap: usize,
    ) -> usize {
        if up_to_utc <= after_utc || cap == 0 {
            return 0;
        }
        let (occurrences, _) = self.next_occurrences_with_notes(tz, after_utc, cap);
        occurrences
            .into_iter()
            .take_while(|occ| occ.scheduled_utc <= up_to_utc)
            .count()
    }
}

impl FromStr for CronSchedule {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for CronSchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.expression)
    }
}

/// A single resolved fire occurrence containing both UTC and localized timestamps.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NextFireOccurrence {
    pub scheduled_utc: DateTime<Utc>,
    pub scheduled_local: DateTime<FixedOffset>,
    pub timezone: String,
    pub local_rfc3339: String,
    pub dst_ambiguous: bool,
}

impl NextFireOccurrence {
    fn from_tz_dt(
        scheduled_utc: DateTime<Utc>,
        local_dt: DateTime<Tz>,
        tz: Tz,
        dst_ambiguous: bool,
    ) -> Self {
        Self {
            scheduled_utc,
            scheduled_local: local_dt.fixed_offset(),
            timezone: tz.name().to_string(),
            local_rfc3339: local_dt.to_rfc3339(),
            dst_ambiguous,
        }
    }

    /// Re-project `scheduled_utc` into a `chrono_tz::Tz` `DateTime`.
    #[must_use]
    pub fn in_tz(&self, tz: Tz) -> DateTime<Tz> {
        self.scheduled_utc.with_timezone(&tz)
    }
}

/// Next-N execution preview (`JOB-02`, aligned with OpenAPI `SchedulePreviewResponse`).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NextFirePreview {
    pub timezone: String,
    pub occurrences: Vec<NextFireOccurrence>,
    pub next_runs_utc: Vec<DateTime<Utc>>,
    pub next_runs_local: Vec<String>,
    pub dst_notes: Vec<String>,
}

/// Outcome of evaluating a missed execution window (`JOB-02`, `AD-18`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MisfireDecision {
    /// Scheduled instant is still in the future (`scheduled_utc > now_utc`).
    NotDue,
    /// Already executed (`last_executed_utc >= scheduled_utc`).
    AlreadyExecuted,
    /// Non-destructive action missed within coalescing window (`<= 600s` default):
    /// coalesce any missed runs into 1 execution.
    CoalesceExecuteOne,
    /// Destructive action (`ExpireDestroy`) still within its execution window (`<= 600s`):
    /// proceed ONLY through guarded pre-notice/countdown flow (NEVER direct delete).
    ProceedWithinWindow,
    /// Non-destructive action missed beyond coalescing window (`> 600s` default):
    /// skip execution and emit an alert.
    SkipAndAlert,
    /// Destructive action (`ExpireDestroy`) missed its execution window (`> 600s`):
    /// MUST transition to `NeedsManualReview` (`WaitingManualVerification`) + re-notice,
    /// NEVER directly back-delete.
    NeedsManualReview,
}

/// Detailed evaluation result from [`evaluate_misfire`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct MisfireEvaluation {
    pub decision: MisfireDecision,
    pub action_kind: ScheduleActionKind,
    pub scheduled_utc: DateTime<Utc>,
    pub evaluated_at_utc: DateTime<Utc>,
    pub elapsed_seconds: i64,
    pub window_seconds: i64,
    pub missed_occurrences_coalesced: usize,
    pub requires_alert: bool,
    pub requires_re_notice: bool,
    pub destruction_state: Option<DestructionState>,
    pub reason: String,
}

/// Deterministic deduplication trigger key `(rule_id, rule_version, target_id, scheduled_utc)`
/// reconstructed across restarts (`JOB-01`, `JOB-02`).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct ScheduleTriggerKey {
    pub rule_id: ScheduleId,
    pub rule_version: i64,
    pub target_id: InstanceId,
    pub scheduled_utc: DateTime<Utc>,
}

impl ScheduleTriggerKey {
    #[must_use]
    pub const fn new(
        rule_id: ScheduleId,
        rule_version: i64,
        target_id: InstanceId,
        scheduled_utc: DateTime<Utc>,
    ) -> Self {
        Self {
            rule_id,
            rule_version,
            target_id,
            scheduled_utc,
        }
    }

    /// Canonical deterministic string dedupe key suitable for `jobs.dedupe_key`.
    #[must_use]
    pub fn to_dedupe_key(&self) -> String {
        format!(
            "sched:{}:v{}:{}:{}",
            self.rule_id,
            self.rule_version,
            self.target_id,
            self.scheduled_utc
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        )
    }

    /// Deterministic SHA-256 hex digest of the trigger tuple.
    #[must_use]
    pub fn to_digest_hex(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.to_dedupe_key().as_bytes());
        hex::encode(hasher.finalize())
    }
}

/// Crash-recovery reconciliation outcome for a scheduled rule.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum RecoveryTriggerAction {
    NoDueOccurrence,
    AlreadyDispatched {
        trigger_key: ScheduleTriggerKey,
        dedupe_key: String,
    },
    Execute {
        trigger_key: ScheduleTriggerKey,
        dedupe_key: String,
        misfire: MisfireEvaluation,
    },
    NeedsManualReview {
        trigger_key: ScheduleTriggerKey,
        dedupe_key: String,
        misfire: MisfireEvaluation,
    },
    Skipped {
        trigger_key: ScheduleTriggerKey,
        dedupe_key: String,
        misfire: MisfireEvaluation,
    },
}

/// Validate a 5-field cron expression returning a human-readable error string
/// (direct port of CloudFuse `src/scheduler/cron.rs::validate`).
pub fn validate(expression: &str) -> Result<(), String> {
    CronSchedule::parse(expression)
        .map(|_| ())
        .map_err(|e| e.message)
}

/// Validate and parse a 5-field cron expression returning [`CoreResult<CronSchedule>`].
pub fn validate_cron_expr(expr: &str) -> CoreResult<CronSchedule> {
    CronSchedule::parse(expr)
}

/// Compute up to `count` next trigger timestamps (UTC epoch milliseconds) from `now_ms`,
/// interpreted in an IANA timezone `tz` (upgraded port of CloudFuse `next_occurrences`).
///
/// Invalid cron expressions, invalid `tz` strings, or unrepresentable `now_ms`
/// yield an empty `Vec`.
#[must_use]
pub fn next_occurrences(expression: &str, tz: &str, now_ms: i64, count: usize) -> Vec<i64> {
    let Ok(cron) = CronSchedule::parse(expression) else {
        return Vec::new();
    };
    let Ok(parsed_tz) = validate_iana_timezone(tz) else {
        return Vec::new();
    };
    let Some(now_utc) = Utc.timestamp_millis_opt(now_ms).single() else {
        return Vec::new();
    };
    let bounded = count.clamp(1, 10);
    let (occurrences, _) = cron.next_occurrences_with_notes(parsed_tz, now_utc, bounded);
    occurrences
        .into_iter()
        .map(|occ| occ.scheduled_utc.timestamp_millis())
        .collect()
}

/// Determine whether the most recent occurrence of `expression` in IANA `tz` fell
/// within `[now_ms - window_ms, now_ms]` (upgraded port of CloudFuse
/// `last_occurrence_within`).
#[must_use]
pub fn last_occurrence_within(
    expression: &str,
    tz: &str,
    now_ms: i64,
    window_ms: i64,
) -> Option<i64> {
    if window_ms < 0 {
        return None;
    }
    let cron = CronSchedule::parse(expression).ok()?;
    let parsed_tz = validate_iana_timezone(tz).ok()?;
    let now_utc = Utc.timestamp_millis_opt(now_ms).single()?;
    let prev = cron.previous_occurrence(parsed_tz, now_utc)?;
    let occurred_ms = prev.scheduled_utc.timestamp_millis();
    let elapsed = now_ms.checked_sub(occurred_ms)?;
    if (0..=window_ms).contains(&elapsed) {
        Some(occurred_ms)
    } else {
        None
    }
}

/// Calculate the next `count` execution occurrences in both UTC and localized IANA
/// timezone with DST notes (`JOB-02`).
pub fn preview_next_fires(
    expression: &str,
    tz: &str,
    after_utc: DateTime<Utc>,
    count: usize,
) -> CoreResult<NextFirePreview> {
    let cron = CronSchedule::parse(expression)?;
    let parsed_tz = validate_iana_timezone(tz)?;
    let bounded = count.min(100);
    let (occurrences, dst_notes) = cron.next_occurrences_with_notes(parsed_tz, after_utc, bounded);
    let next_runs_utc = occurrences.iter().map(|o| o.scheduled_utc).collect();
    let next_runs_local = occurrences
        .iter()
        .map(|o| o.local_rfc3339.clone())
        .collect();

    Ok(NextFirePreview {
        timezone: parsed_tz.name().to_string(),
        occurrences,
        next_runs_utc,
        next_runs_local,
        dst_notes,
    })
}

/// Calculate the standard next-5 execution preview in both UTC and localized IANA
/// timezone (`JOB-02`).
pub fn preview_next_5(
    expression: &str,
    tz: &str,
    after_utc: DateTime<Utc>,
) -> CoreResult<NextFirePreview> {
    preview_next_fires(expression, tz, after_utc, 5)
}

/// Evaluate a missed execution window for a specific scheduled timestamp (`JOB-02`, `AD-18`).
///
/// Rules:
/// - Default coalescing window is [`DEFAULT_MISFIRE_WINDOW_SECONDS`] (`600s` / 10 minutes).
/// - If `now_utc < scheduled_utc` -> [`MisfireDecision::NotDue`].
/// - If `last_executed_utc >= Some(scheduled_utc)` -> [`MisfireDecision::AlreadyExecuted`].
/// - For non-destructive actions:
///   - `elapsed <= window_seconds` -> [`MisfireDecision::CoalesceExecuteOne`].
///   - `elapsed > window_seconds` -> [`MisfireDecision::SkipAndAlert`] (`requires_alert = true`).
/// - For destructive expiry action (`ScheduleActionKind::ExpireDestroy`):
///   - `elapsed <= window_seconds` -> [`MisfireDecision::ProceedWithinWindow`] (enters guarded
///     pre-notice/countdown flow; never directly deletes).
///   - `elapsed > window_seconds` -> [`MisfireDecision::NeedsManualReview`] with
///     `requires_alert = true`, `requires_re_notice = true`, and
///     `destruction_state = Some(DestructionState::WaitingManualVerification)`
///     (NEVER directly back-deletes!).
#[must_use]
pub fn evaluate_misfire(
    action_kind: ScheduleActionKind,
    scheduled_utc: DateTime<Utc>,
    now_utc: DateTime<Utc>,
    window_seconds: Option<i64>,
    last_executed_utc: Option<DateTime<Utc>>,
) -> MisfireEvaluation {
    evaluate_misfire_with_count(
        action_kind,
        scheduled_utc,
        now_utc,
        window_seconds,
        last_executed_utc,
        1,
    )
}

fn evaluate_misfire_with_count(
    action_kind: ScheduleActionKind,
    scheduled_utc: DateTime<Utc>,
    now_utc: DateTime<Utc>,
    window_seconds: Option<i64>,
    last_executed_utc: Option<DateTime<Utc>>,
    missed_count: usize,
) -> MisfireEvaluation {
    let window = window_seconds
        .unwrap_or(DEFAULT_MISFIRE_WINDOW_SECONDS)
        .max(0);
    let elapsed = (now_utc - scheduled_utc).num_seconds();

    if now_utc < scheduled_utc {
        return MisfireEvaluation {
            decision: MisfireDecision::NotDue,
            action_kind,
            scheduled_utc,
            evaluated_at_utc: now_utc,
            elapsed_seconds: elapsed,
            window_seconds: window,
            missed_occurrences_coalesced: 0,
            requires_alert: false,
            requires_re_notice: false,
            destruction_state: None,
            reason: "scheduled execution time is in the future".to_string(),
        };
    }

    if last_executed_utc.is_some_and(|last| last >= scheduled_utc) {
        return MisfireEvaluation {
            decision: MisfireDecision::AlreadyExecuted,
            action_kind,
            scheduled_utc,
            evaluated_at_utc: now_utc,
            elapsed_seconds: elapsed,
            window_seconds: window,
            missed_occurrences_coalesced: 0,
            requires_alert: false,
            requires_re_notice: false,
            destruction_state: None,
            reason: "scheduled occurrence already executed".to_string(),
        };
    }

    let is_destructive = matches!(action_kind, ScheduleActionKind::ExpireDestroy);
    if elapsed <= window {
        if is_destructive {
            MisfireEvaluation {
                decision: MisfireDecision::ProceedWithinWindow,
                action_kind,
                scheduled_utc,
                evaluated_at_utc: now_utc,
                elapsed_seconds: elapsed,
                window_seconds: window,
                missed_occurrences_coalesced: 1,
                requires_alert: false,
                requires_re_notice: false,
                destruction_state: Some(DestructionState::PendingPreNotice),
                reason: format!(
                    "expiry-destroy within {window}s execution window (elapsed {elapsed}s); proceed only via guarded pre-notice/countdown"
                ),
            }
        } else {
            MisfireEvaluation {
                decision: MisfireDecision::CoalesceExecuteOne,
                action_kind,
                scheduled_utc,
                evaluated_at_utc: now_utc,
                elapsed_seconds: elapsed,
                window_seconds: window,
                missed_occurrences_coalesced: missed_count.max(1),
                requires_alert: false,
                requires_re_notice: false,
                destruction_state: None,
                reason: format!(
                    "missed execution within {window}s coalescing window (elapsed {elapsed}s); coalesced {count} occurrence(s) into 1 execution",
                    count = missed_count.max(1)
                ),
            }
        }
    } else if is_destructive {
        MisfireEvaluation {
            decision: MisfireDecision::NeedsManualReview,
            action_kind,
            scheduled_utc,
            evaluated_at_utc: now_utc,
            elapsed_seconds: elapsed,
            window_seconds: window,
            missed_occurrences_coalesced: 0,
            requires_alert: true,
            requires_re_notice: true,
            destruction_state: Some(DestructionState::WaitingManualVerification),
            reason: format!(
                "expire_destroy missed execution window by {elapsed}s (> {window}s); transitioned to NeedsManualReview with re-notice (direct back-delete forbidden)"
            ),
        }
    } else {
        MisfireEvaluation {
            decision: MisfireDecision::SkipAndAlert,
            action_kind,
            scheduled_utc,
            evaluated_at_utc: now_utc,
            elapsed_seconds: elapsed,
            window_seconds: window,
            missed_occurrences_coalesced: 0,
            requires_alert: true,
            requires_re_notice: false,
            destruction_state: None,
            reason: format!(
                "missed execution window by {elapsed}s (> {window}s); skipped and alert emitted"
            ),
        }
    }
}

/// Evaluate misfire status for a cron schedule at `now_utc`, counting missed occurrences
/// after `last_executed_utc` so multiple missed fires within the coalescing window
/// collapse to 1 execution.
pub fn evaluate_cron_misfire(
    expression: &str,
    tz: &str,
    action_kind: ScheduleActionKind,
    now_utc: DateTime<Utc>,
    window_seconds: Option<i64>,
    last_executed_utc: Option<DateTime<Utc>>,
) -> CoreResult<Option<MisfireEvaluation>> {
    let cron = CronSchedule::parse(expression)?;
    let parsed_tz = validate_iana_timezone(tz)?;
    let Some(latest_due) = cron.previous_occurrence(parsed_tz, now_utc) else {
        return Ok(None);
    };

    if last_executed_utc.is_some_and(|last| last >= latest_due.scheduled_utc) {
        return Ok(Some(evaluate_misfire_with_count(
            action_kind,
            latest_due.scheduled_utc,
            now_utc,
            window_seconds,
            last_executed_utc,
            0,
        )));
    }

    let missed_count = match last_executed_utc {
        Some(last) => cron.count_occurrences_between(parsed_tz, last, now_utc, 1_000),
        None => 1,
    };

    Ok(Some(evaluate_misfire_with_count(
        action_kind,
        latest_due.scheduled_utc,
        now_utc,
        window_seconds,
        last_executed_utc,
        missed_count,
    )))
}

/// Reconstruct the deterministic deduplication trigger key
/// `(rule_id, rule_version, target_id, scheduled_utc)` (`JOB-01`, `JOB-02`).
#[must_use]
pub const fn reconstruct_trigger_key(
    rule_id: ScheduleId,
    rule_version: i64,
    target_id: InstanceId,
    scheduled_utc: DateTime<Utc>,
) -> ScheduleTriggerKey {
    ScheduleTriggerKey::new(rule_id, rule_version, target_id, scheduled_utc)
}

/// Reconstruct and evaluate crash-recovery action for a cron rule across restarts,
/// guaranteeing zero duplicate fires against `persisted_dedupe_keys` and `last_executed_utc`.
#[allow(clippy::too_many_arguments)]
pub fn recover_cron_trigger(
    rule_id: ScheduleId,
    rule_version: i64,
    target_id: InstanceId,
    expression: &str,
    tz: &str,
    action_kind: ScheduleActionKind,
    now_utc: DateTime<Utc>,
    window_seconds: Option<i64>,
    last_executed_utc: Option<DateTime<Utc>>,
    persisted_dedupe_keys: &HashSet<String>,
) -> CoreResult<RecoveryTriggerAction> {
    let Some(misfire) = evaluate_cron_misfire(
        expression,
        tz,
        action_kind,
        now_utc,
        window_seconds,
        last_executed_utc,
    )?
    else {
        return Ok(RecoveryTriggerAction::NoDueOccurrence);
    };

    Ok(resolve_recovery_action(
        rule_id,
        rule_version,
        target_id,
        misfire,
        persisted_dedupe_keys,
    ))
}

/// Reconstruct and evaluate crash-recovery action for a one-shot or expiry schedule
/// across restarts without duplicate fires.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn recover_oneshot_trigger(
    rule_id: ScheduleId,
    rule_version: i64,
    target_id: InstanceId,
    scheduled_utc: DateTime<Utc>,
    action_kind: ScheduleActionKind,
    now_utc: DateTime<Utc>,
    window_seconds: Option<i64>,
    last_executed_utc: Option<DateTime<Utc>>,
    persisted_dedupe_keys: &HashSet<String>,
) -> RecoveryTriggerAction {
    let misfire = evaluate_misfire(
        action_kind,
        scheduled_utc,
        now_utc,
        window_seconds,
        last_executed_utc,
    );
    resolve_recovery_action(
        rule_id,
        rule_version,
        target_id,
        misfire,
        persisted_dedupe_keys,
    )
}

fn resolve_recovery_action(
    rule_id: ScheduleId,
    rule_version: i64,
    target_id: InstanceId,
    misfire: MisfireEvaluation,
    persisted_dedupe_keys: &HashSet<String>,
) -> RecoveryTriggerAction {
    let trigger_key =
        reconstruct_trigger_key(rule_id, rule_version, target_id, misfire.scheduled_utc);
    let dedupe_key = trigger_key.to_dedupe_key();

    if misfire.decision == MisfireDecision::NotDue {
        return RecoveryTriggerAction::NoDueOccurrence;
    }

    if misfire.decision == MisfireDecision::AlreadyExecuted
        || persisted_dedupe_keys.contains(&dedupe_key)
    {
        return RecoveryTriggerAction::AlreadyDispatched {
            trigger_key,
            dedupe_key,
        };
    }

    match misfire.decision {
        MisfireDecision::CoalesceExecuteOne | MisfireDecision::ProceedWithinWindow => {
            RecoveryTriggerAction::Execute {
                trigger_key,
                dedupe_key,
                misfire,
            }
        }
        MisfireDecision::NeedsManualReview => RecoveryTriggerAction::NeedsManualReview {
            trigger_key,
            dedupe_key,
            misfire,
        },
        MisfireDecision::SkipAndAlert => RecoveryTriggerAction::Skipped {
            trigger_key,
            dedupe_key,
            misfire,
        },
        MisfireDecision::NotDue | MisfireDecision::AlreadyExecuted => unreachable!(),
    }
}

/// Input parameters for computing next execution occurrences across all 7 [`ScheduleKind`]s
/// (`one_shot`, `daily`, `weekly`, `cron`, `after_create`, `after_runtime`, `expires_at`).
#[derive(Clone, Debug)]
pub struct ScheduleTriggerSpec<'a> {
    pub kind: ScheduleKind,
    pub cron_expr: Option<&'a str>,
    pub iana_timezone: &'a str,
    pub run_at_utc: Option<DateTime<Utc>>,
    pub duration_seconds: Option<i64>,
    pub accumulated_running_seconds: i64,
    pub expires_at: Option<DateTime<Utc>>,
    pub anchor_created_at: Option<DateTime<Utc>>,
    pub is_instance_running: bool,
    pub missing_runtime_state: bool,
    pub is_preview: bool,
}

/// Check whether an instant in `tz` corresponds to an ambiguous (fall-back) local wall time.
#[must_use]
pub fn is_ambiguous_local_instant(tz: Tz, utc: DateTime<Utc>) -> bool {
    let local_naive = utc.with_timezone(&tz).naive_local();
    matches!(
        tz.from_local_datetime(&local_naive),
        LocalResult::Ambiguous(_, _)
    )
}

/// Resolve a local wall-clock [`NaiveDateTime`] in `tz` using CloudPilot DST guarantees:
/// - Spring-forward non-existent time (`LocalResult::None`) -> `None` (skipped)
/// - Fall-back ambiguous time (`LocalResult::Ambiguous`) -> earliest instant (`dst_ambiguous = true`)
#[must_use]
pub fn resolve_local_datetime_dst(tz: Tz, naive_dt: NaiveDateTime) -> Option<NextFireOccurrence> {
    match tz.from_local_datetime(&naive_dt) {
        LocalResult::None => None,
        LocalResult::Single(local_dt) => Some(NextFireOccurrence::from_tz_dt(
            local_dt.with_timezone(&Utc),
            local_dt,
            tz,
            false,
        )),
        LocalResult::Ambiguous(earliest, _latest) => Some(NextFireOccurrence::from_tz_dt(
            earliest.with_timezone(&Utc),
            earliest,
            tz,
            true,
        )),
    }
}

/// Derive a canonical 5-field daily cron expression (`"<min> <hour> * * *"`) from a UTC anchor
/// timestamp projected into an IANA timezone `tz`.
#[must_use]
pub fn derive_daily_cron_from_utc(tz: Tz, anchor_utc: DateTime<Utc>) -> String {
    let local = anchor_utc.with_timezone(&tz);
    format!("{} {} * * *", local.minute(), local.hour())
}

/// Derive a canonical 5-field weekly cron expression (`"<min> <hour> * * <dow>"`) from a UTC
/// anchor timestamp projected into an IANA timezone `tz` (Sunday = 0).
#[must_use]
pub fn derive_weekly_cron_from_utc(tz: Tz, anchor_utc: DateTime<Utc>) -> String {
    let local = anchor_utc.with_timezone(&tz);
    let dow = local.weekday().num_days_from_sunday();
    format!("{} {} * * {}", local.minute(), local.hour(), dow)
}

/// Resolve the effective 5-field [`CronSchedule`] for `cron`, `daily`, or `weekly` rules.
pub fn resolve_recurring_cron(
    kind: ScheduleKind,
    cron_expr: Option<&str>,
    run_at_utc: Option<DateTime<Utc>>,
    tz: Tz,
) -> CoreResult<CronSchedule> {
    match kind {
        ScheduleKind::Cron => {
            let expr = cron_expr
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "cron_expr is required for cron schedules",
                    )
                    .with_detail("cron_expr", "required for schedule kind 'cron'")
                })?;
            CronSchedule::parse(expr)
        }
        ScheduleKind::Daily => {
            if let Some(expr) = cron_expr.map(str::trim).filter(|s| !s.is_empty()) {
                CronSchedule::parse(expr)
            } else if let Some(anchor) = run_at_utc {
                CronSchedule::parse(&derive_daily_cron_from_utc(tz, anchor))
            } else {
                Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "daily schedule requires cron_expr or run_at timestamp",
                )
                .with_detail("run_at", "provide run_at or cron_expr for daily schedule"))
            }
        }
        ScheduleKind::Weekly => {
            if let Some(expr) = cron_expr.map(str::trim).filter(|s| !s.is_empty()) {
                CronSchedule::parse(expr)
            } else if let Some(anchor) = run_at_utc {
                CronSchedule::parse(&derive_weekly_cron_from_utc(tz, anchor))
            } else {
                Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "weekly schedule requires cron_expr or run_at timestamp",
                )
                .with_detail("run_at", "provide run_at or cron_expr for weekly schedule"))
            }
        }
        other => Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("schedule kind {other:?} is not a recurring cron schedule"),
        )),
    }
}

/// Compute up to `count` (capped at 100) next execution occurrences in UTC and localized IANA
/// timezone across all 7 [`ScheduleKind`] variants (`JOB-02`).
pub fn compute_next_runs_for_spec(
    spec: &ScheduleTriggerSpec<'_>,
    after_utc: DateTime<Utc>,
    count: usize,
) -> CoreResult<NextFirePreview> {
    let tz = validate_iana_timezone(spec.iana_timezone)?;
    let bounded = count.min(100);
    if bounded == 0 {
        return Ok(NextFirePreview {
            timezone: tz.name().to_string(),
            occurrences: Vec::new(),
            next_runs_utc: Vec::new(),
            next_runs_local: Vec::new(),
            dst_notes: Vec::new(),
        });
    }

    match spec.kind {
        ScheduleKind::Cron | ScheduleKind::Daily | ScheduleKind::Weekly => {
            let cron = resolve_recurring_cron(spec.kind, spec.cron_expr, spec.run_at_utc, tz)?;
            let (occurrences, dst_notes) = cron.next_occurrences_with_notes(tz, after_utc, bounded);
            let next_runs_utc = occurrences.iter().map(|o| o.scheduled_utc).collect();
            let next_runs_local = occurrences
                .iter()
                .map(|o| o.local_rfc3339.clone())
                .collect();
            Ok(NextFirePreview {
                timezone: tz.name().to_string(),
                occurrences,
                next_runs_utc,
                next_runs_local,
                dst_notes,
            })
        }
        ScheduleKind::OneShot => {
            let run_at = spec.run_at_utc.ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "run_at is required for one_shot schedules",
                )
                .with_detail("run_at", "required for schedule kind 'one_shot'")
            })?;
            let mut occurrences = Vec::new();
            if run_at > after_utc {
                let local_dt = run_at.with_timezone(&tz);
                occurrences.push(NextFireOccurrence::from_tz_dt(
                    run_at,
                    local_dt,
                    tz,
                    is_ambiguous_local_instant(tz, run_at),
                ));
            }
            let next_runs_utc = occurrences.iter().map(|o| o.scheduled_utc).collect();
            let next_runs_local = occurrences
                .iter()
                .map(|o| o.local_rfc3339.clone())
                .collect();
            Ok(NextFirePreview {
                timezone: tz.name().to_string(),
                occurrences,
                next_runs_utc,
                next_runs_local,
                dst_notes: Vec::new(),
            })
        }
        ScheduleKind::AfterCreate => {
            let duration_secs = spec.duration_seconds.filter(|&d| d > 0).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "duration_minutes must be >= 1 for after_create schedules",
                )
                .with_detail("duration_minutes", "must be a positive integer")
            })?;
            let anchor = spec.anchor_created_at.unwrap_or(after_utc);
            let target_utc = anchor + Duration::seconds(duration_secs);
            let mut occurrences = Vec::new();
            if target_utc > after_utc || (spec.is_preview && target_utc >= after_utc) {
                let local_dt = target_utc.with_timezone(&tz);
                occurrences.push(NextFireOccurrence::from_tz_dt(
                    target_utc,
                    local_dt,
                    tz,
                    is_ambiguous_local_instant(tz, target_utc),
                ));
            }
            let next_runs_utc = occurrences.iter().map(|o| o.scheduled_utc).collect();
            let next_runs_local = occurrences
                .iter()
                .map(|o| o.local_rfc3339.clone())
                .collect();
            Ok(NextFirePreview {
                timezone: tz.name().to_string(),
                occurrences,
                next_runs_utc,
                next_runs_local,
                dst_notes: Vec::new(),
            })
        }
        ScheduleKind::AfterRuntime => {
            let duration_secs = spec.duration_seconds.filter(|&d| d > 0).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "duration_minutes must be >= 1 for after_runtime schedules",
                )
                .with_detail("duration_minutes", "must be a positive integer")
            })?;
            let mut dst_notes = Vec::new();
            let mut occurrences = Vec::new();

            if spec.missing_runtime_state {
                dst_notes.push(
                    "runtime state has missing verification gap; verification required before trigger"
                        .to_string(),
                );
            } else if spec.is_instance_running || spec.is_preview {
                let remaining = duration_secs
                    .saturating_sub(spec.accumulated_running_seconds.max(0))
                    .max(0);
                let target_utc = after_utc + Duration::seconds(remaining);
                let local_dt = target_utc.with_timezone(&tz);
                occurrences.push(NextFireOccurrence::from_tz_dt(
                    target_utc,
                    local_dt,
                    tz,
                    is_ambiguous_local_instant(tz, target_utc),
                ));
            } else {
                dst_notes.push(
                    "instance is not currently running; after_runtime accumulator is paused"
                        .to_string(),
                );
            }

            let next_runs_utc = occurrences.iter().map(|o| o.scheduled_utc).collect();
            let next_runs_local = occurrences
                .iter()
                .map(|o| o.local_rfc3339.clone())
                .collect();
            Ok(NextFirePreview {
                timezone: tz.name().to_string(),
                occurrences,
                next_runs_utc,
                next_runs_local,
                dst_notes,
            })
        }
        ScheduleKind::ExpiresAt => {
            let expires_at = spec.expires_at.or(spec.run_at_utc).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "run_at (expires_at) is required for expires_at schedules",
                )
                .with_detail("run_at", "required for schedule kind 'expires_at'")
            })?;
            let mut occurrences = Vec::new();
            if expires_at > after_utc || (spec.is_preview && expires_at >= after_utc) {
                let local_dt = expires_at.with_timezone(&tz);
                occurrences.push(NextFireOccurrence::from_tz_dt(
                    expires_at,
                    local_dt,
                    tz,
                    is_ambiguous_local_instant(tz, expires_at),
                ));
            }
            let next_runs_utc = occurrences.iter().map(|o| o.scheduled_utc).collect();
            let next_runs_local = occurrences
                .iter()
                .map(|o| o.local_rfc3339.clone())
                .collect();
            Ok(NextFirePreview {
                timezone: tz.name().to_string(),
                occurrences,
                next_runs_utc,
                next_runs_local,
                dst_notes: Vec::new(),
            })
        }
    }
}

/// Compute the initial `next_run_at` when creating, updating, or resuming a schedule.
/// Returns `None` when the schedule is paused or has no future occurrence.
pub fn compute_initial_next_run(
    spec: &ScheduleTriggerSpec<'_>,
    now_utc: DateTime<Utc>,
    is_paused: bool,
) -> CoreResult<Option<DateTime<Utc>>> {
    if is_paused {
        return Ok(None);
    }
    match spec.kind {
        ScheduleKind::AfterRuntime => {
            let duration_secs = spec.duration_seconds.filter(|&d| d > 0).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "duration_minutes must be >= 1 for after_runtime schedules",
                )
            })?;
            if spec.missing_runtime_state {
                return Ok(None);
            }
            if spec.accumulated_running_seconds >= duration_secs {
                return Ok(Some(now_utc));
            }
            if spec.is_instance_running {
                let remaining =
                    duration_secs.saturating_sub(spec.accumulated_running_seconds.max(0));
                return Ok(Some(now_utc + Duration::seconds(remaining)));
            }
            Ok(None)
        }
        ScheduleKind::OneShot => {
            let run_at = spec.run_at_utc.ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "run_at is required for one_shot schedules",
                )
            })?;
            Ok(Some(run_at))
        }
        ScheduleKind::ExpiresAt => {
            let expires_at = spec.expires_at.or(spec.run_at_utc).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "run_at (expires_at) is required for expires_at schedules",
                )
            })?;
            Ok(Some(expires_at))
        }
        ScheduleKind::AfterCreate => {
            let duration_secs = spec.duration_seconds.filter(|&d| d > 0).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "duration_minutes must be >= 1 for after_create schedules",
                )
            })?;
            let anchor = spec.anchor_created_at.unwrap_or(now_utc);
            Ok(Some(anchor + Duration::seconds(duration_secs)))
        }
        ScheduleKind::Cron | ScheduleKind::Daily | ScheduleKind::Weekly => {
            let preview = compute_next_runs_for_spec(spec, now_utc, 1)?;
            Ok(preview.next_runs_utc.into_iter().next())
        }
    }
}

/// Compute the next `next_run_at` after firing/claiming an occurrence at `executed_or_due_utc`.
pub fn compute_next_run_after_execution(
    spec: &ScheduleTriggerSpec<'_>,
    after_utc: DateTime<Utc>,
) -> CoreResult<Option<DateTime<Utc>>> {
    match spec.kind {
        ScheduleKind::OneShot
        | ScheduleKind::AfterCreate
        | ScheduleKind::AfterRuntime
        | ScheduleKind::ExpiresAt => Ok(None),
        ScheduleKind::Cron | ScheduleKind::Daily | ScheduleKind::Weekly => {
            let preview = compute_next_runs_for_spec(spec, after_utc, 1)?;
            Ok(preview.next_runs_utc.into_iter().next())
        }
    }
}

/// Compute an optional pre-expiration reminder timestamp (`expires_at - notify_before_seconds`).
#[must_use]
pub fn compute_expiry_reminder_at(
    expires_at: Option<DateTime<Utc>>,
    notify_before_seconds: Option<i32>,
) -> Option<DateTime<Utc>> {
    let exp = expires_at?;
    let lead = notify_before_seconds.filter(|&s| s > 0)?;
    Some(exp - Duration::seconds(i64::from(lead)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldKind {
    Minute,
    Hour,
    DayOfMonth,
    Month,
    DayOfWeek,
}

fn parse_field_mask(field: &str, min: u32, max: u32, kind: FieldKind) -> CoreResult<u64> {
    if field.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "cron field cannot be empty",
        ));
    }

    let max_step = match kind {
        FieldKind::DayOfWeek => 7,
        _ => max - min + 1,
    };

    let mut mask = 0u64;
    for part in field.split(',') {
        if part.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("empty list item in cron field '{field}'"),
            ));
        }

        let (base, step) = match part.split_once('/') {
            Some((lhs, rhs)) => {
                if rhs.is_empty() || !rhs.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!("invalid step '{rhs}' in cron field '{field}'"),
                    ));
                }
                let parsed_step: u32 = rhs.parse().map_err(|_| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        format!("invalid step '{rhs}' in cron field '{field}'"),
                    )
                })?;
                if parsed_step == 0 || parsed_step > max_step {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!(
                            "step {parsed_step} out of range 1..={max_step} in cron field '{field}'"
                        ),
                    ));
                }
                (lhs, Some(parsed_step))
            }
            None => (part, None),
        };

        if base == "*" {
            let s = step.unwrap_or(1);
            let upper = if kind == FieldKind::DayOfWeek { 6 } else { max };
            for v in (min..=upper).step_by(s as usize) {
                mask |= 1u64 << v;
            }
            continue;
        }

        if let Some((start_raw, end_raw)) = base.split_once('-') {
            let start = parse_atom(start_raw, min, max, kind, field)?;
            let mut end = parse_atom(end_raw, min, max, kind, field)?;
            if kind == FieldKind::DayOfWeek
                && end == 0
                && start > 0
                && end_raw.eq_ignore_ascii_case("sun")
            {
                end = 7;
            }
            if start > end {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("range {start}-{end} is inverted in cron field '{field}'"),
                ));
            }
            let s = step.unwrap_or(1);
            for v in (start..=end).step_by(s as usize) {
                mask |= 1u64 << v;
            }
            continue;
        }

        let value = parse_atom(base, min, max, kind, field)?;
        if let Some(s) = step {
            let upper = if kind == FieldKind::DayOfWeek && value <= 6 {
                6
            } else {
                max
            };
            for v in (value..=upper).step_by(s as usize) {
                mask |= 1u64 << v;
            }
        } else {
            mask |= 1u64 << value;
        }
    }

    if mask == 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("cron field '{field}' produced no valid values"),
        ));
    }

    Ok(mask)
}

fn parse_atom(raw: &str, min: u32, max: u32, kind: FieldKind, full_field: &str) -> CoreResult<u32> {
    if raw.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("empty token in cron field '{full_field}'"),
        ));
    }

    if raw.bytes().all(|b| b.is_ascii_digit()) {
        let value: u32 = raw.parse().map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("numeric overflow in cron field '{full_field}'"),
            )
        })?;
        if value < min || value > max {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("value {value} out of range {min}..={max} in cron field '{full_field}'"),
            ));
        }
        return Ok(value);
    }

    let named = match kind {
        FieldKind::Month => match raw.to_ascii_lowercase().as_str() {
            "jan" => Some(1),
            "feb" => Some(2),
            "mar" => Some(3),
            "apr" => Some(4),
            "may" => Some(5),
            "jun" => Some(6),
            "jul" => Some(7),
            "aug" => Some(8),
            "sep" => Some(9),
            "oct" => Some(10),
            "nov" => Some(11),
            "dec" => Some(12),
            _ => None,
        },
        FieldKind::DayOfWeek => match raw.to_ascii_lowercase().as_str() {
            "sun" => Some(0),
            "mon" => Some(1),
            "tue" => Some(2),
            "wed" => Some(3),
            "thu" => Some(4),
            "fri" => Some(5),
            "sat" => Some(6),
            _ => None,
        },
        FieldKind::Minute | FieldKind::Hour | FieldKind::DayOfMonth => None,
    };

    named.ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid token '{raw}' in cron field '{full_field}'"),
        )
    })
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn estimated_nonexistent_after(tz: Tz, naive_dt: NaiveDateTime, after_utc: DateTime<Utc>) -> bool {
    let earlier_probe = naive_dt - Duration::hours(2);
    match tz.from_local_datetime(&earlier_probe) {
        LocalResult::Single(dt) => (dt.with_timezone(&Utc) + Duration::hours(2)) > after_utc,
        LocalResult::Ambiguous(dt, _) => (dt.with_timezone(&Utc) + Duration::hours(2)) > after_utc,
        LocalResult::None => naive_dt > after_utc.with_timezone(&tz).naive_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Ported CloudFuse upstream tests (upgraded to IANA timezones) ---

    #[test]
    fn validates_five_fields() {
        assert!(validate("0 9 * * *").is_ok());
        assert!(validate("*/5 * * * *").is_ok());
        assert!(validate("0 9 * *").is_err());
        assert!(validate("").is_err());
        assert!(validate("nonsense here now please").is_err());
    }

    #[test]
    fn next_occurrences_respect_local_timezone() {
        // 2026-12-10T00:00:00Z == Asia/Shanghai 08:00
        let now = 1_796_860_800_000;
        let next = next_occurrences("0 9 * * *", "Asia/Shanghai", now, 3);
        assert_eq!(next.len(), 3);
        // First trigger: Shanghai 09:00 == UTC 01:00
        assert_eq!(next[0], 1_796_864_400_000);
        // 24 hours apart
        assert_eq!(next[1] - next[0], 86_400_000);
    }

    #[test]
    fn last_occurrence_within_window() {
        // Shanghai 09:05, cron 09:00 -> triggered 5 minutes ago
        let now = 1_796_864_400_000 + 5 * 60_000;
        let hit = last_occurrence_within("0 9 * * *", "Asia/Shanghai", now, 10 * 60_000);
        assert_eq!(hit, Some(1_796_864_400_000));

        // Narrow window to 4 minutes -> out of window
        assert!(last_occurrence_within("0 9 * * *", "Asia/Shanghai", now, 4 * 60_000).is_none());
    }

    #[test]
    fn invalid_expression_yields_none() {
        assert!(
            last_occurrence_within("bogus", "Asia/Shanghai", 1_796_864_400_000, 600_000).is_none()
        );
        assert!(next_occurrences("bogus", "Asia/Shanghai", 1_796_864_400_000, 3).is_empty());
        // Upstream fixed-offset strings like "UTC+8" are rejected by IANA validation.
        assert!(validate_iana_timezone("UTC+8").is_err());
        assert!(next_occurrences("0 9 * * *", "UTC+8", 1_796_860_800_000, 3).is_empty());
    }
}
