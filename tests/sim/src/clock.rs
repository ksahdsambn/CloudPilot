//! Deterministic simulation clock (`SimClock`) supporting UTC month boundaries and IANA DST transitions.

use chrono::{
    DateTime, Datelike, Duration, LocalResult, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc,
};
use chrono_tz::Tz;
use cp_core::{Clock, CoreError, CoreResult, ErrorCode};
use std::sync::{Arc, Mutex};

/// Policy when resolving an ambiguous local wall-clock time during a DST fall-back transition.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DstAmbiguousPreference {
    Earliest,
    Latest,
    Reject,
}

/// Controlled deterministic clock for `B08` simulation & `B04`/`D09`/`D28`/`D30` time-travel tests.
#[derive(Clone, Debug)]
pub struct SimClock {
    now: Arc<Mutex<DateTime<Utc>>>,
}

impl SimClock {
    #[must_use]
    pub fn new(initial: DateTime<Utc>) -> Self {
        Self {
            now: Arc::new(Mutex::new(initial)),
        }
    }

    pub fn from_ymd_hms(
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        min: u32,
        sec: u32,
    ) -> CoreResult<Self> {
        let date = NaiveDate::from_ymd_opt(year, month, day).ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid UTC date {year:04}-{month:02}-{day:02}"),
            )
        })?;
        let time = NaiveTime::from_hms_opt(hour, min, sec).ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid UTC time {hour:02}:{min:02}:{sec:02}"),
            )
        })?;
        Ok(Self::new(DateTime::<Utc>::from_naive_utc_and_offset(
            date.and_time(time),
            Utc,
        )))
    }

    pub fn advance(&self, delta: Duration) {
        let mut guard = self.now.lock().expect("sim clock mutex poisoned");
        *guard += delta;
    }

    pub fn advance_seconds(&self, seconds: i64) {
        self.advance(Duration::seconds(seconds));
    }

    pub fn advance_minutes(&self, minutes: i64) {
        self.advance(Duration::minutes(minutes));
    }

    pub fn advance_hours(&self, hours: i64) {
        self.advance(Duration::hours(hours));
    }

    pub fn advance_days(&self, days: i64) {
        self.advance(Duration::days(days));
    }

    pub fn set(&self, ts: DateTime<Utc>) {
        let mut guard = self.now.lock().expect("sim clock mutex poisoned");
        *guard = ts;
    }

    pub fn jump_to(&self, ts: DateTime<Utc>) {
        self.set(ts);
    }

    #[must_use]
    pub fn utc_date(&self) -> NaiveDate {
        self.now_utc().date_naive()
    }

    #[must_use]
    pub fn utc_billing_month(&self) -> NaiveDate {
        let d = self.now_utc().date_naive();
        NaiveDate::from_ymd_opt(d.year(), d.month(), 1).expect("day 1 of month is always valid")
    }

    /// Jump forward to `00:00:00 UTC` of the next calendar day.
    pub fn jump_to_next_utc_day_boundary(&self) -> DateTime<Utc> {
        let mut guard = self.now.lock().expect("sim clock mutex poisoned");
        let next_day = guard
            .date_naive()
            .succ_opt()
            .expect("next UTC date within range");
        let next_ts = DateTime::<Utc>::from_naive_utc_and_offset(
            next_day.and_hms_opt(0, 0, 0).expect("midnight valid"),
            Utc,
        );
        *guard = next_ts;
        next_ts
    }

    /// Jump forward to `00:00:00 UTC` of day 1 of the next UTC month (handles Dec -> Jan rollover & leap years).
    pub fn jump_to_next_utc_month_boundary(&self) -> DateTime<Utc> {
        let mut guard = self.now.lock().expect("sim clock mutex poisoned");
        let d = guard.date_naive();
        let (year, month) = if d.month() == 12 {
            (d.year() + 1, 1)
        } else {
            (d.year(), d.month() + 1)
        };
        let first_of_next = NaiveDate::from_ymd_opt(year, month, 1)
            .expect("first day of next month is always valid");
        let next_ts = DateTime::<Utc>::from_naive_utc_and_offset(
            first_of_next.and_hms_opt(0, 0, 0).expect("midnight valid"),
            Utc,
        );
        *guard = next_ts;
        next_ts
    }

    /// View current instant in an IANA timezone.
    #[must_use]
    pub fn now_in_tz(&self, tz: Tz) -> DateTime<Tz> {
        self.now_utc().with_timezone(&tz)
    }

    /// Resolve a wall-clock `NaiveDateTime` in `tz` to UTC, explicitly handling DST gaps and folds.
    pub fn resolve_local_datetime(
        tz: Tz,
        local: NaiveDateTime,
        preference: DstAmbiguousPreference,
    ) -> CoreResult<DateTime<Utc>> {
        match tz.from_local_datetime(&local) {
            LocalResult::Single(dt) => Ok(dt.with_timezone(&Utc)),
            LocalResult::Ambiguous(earliest, latest) => match preference {
                DstAmbiguousPreference::Earliest => Ok(earliest.with_timezone(&Utc)),
                DstAmbiguousPreference::Latest => Ok(latest.with_timezone(&Utc)),
                DstAmbiguousPreference::Reject => Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("ambiguous local time {local} in timezone {tz}"),
                )),
            },
            LocalResult::None => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("nonexistent local time {local} during DST spring-forward in {tz}"),
            )),
        }
    }

    /// Jump clock to a wall-clock `NaiveDateTime` in `tz` (errors on spring-forward nonexistent gap).
    pub fn jump_to_local(
        &self,
        tz: Tz,
        local: NaiveDateTime,
        preference: DstAmbiguousPreference,
    ) -> CoreResult<DateTime<Utc>> {
        let utc = Self::resolve_local_datetime(tz, local, preference)?;
        self.set(utc);
        Ok(utc)
    }

    /// Jump clock to `local` in `tz`, or if `local` falls inside a DST spring-forward gap,
    /// advance to the first valid instant after the DST transition (`JOB-02` skip-gap semantics).
    pub fn jump_to_local_skipping_gap(
        &self,
        tz: Tz,
        local: NaiveDateTime,
        preference: DstAmbiguousPreference,
    ) -> CoreResult<DateTime<Utc>> {
        if let Ok(utc) = Self::resolve_local_datetime(tz, local, preference) {
            self.set(utc);
            return Ok(utc);
        }
        // Probe minute-by-minute up to 3 hours to land on the exact post-transition valid minute.
        for mins in 1..=180 {
            let candidate = local + Duration::minutes(mins);
            if let Ok(utc) = Self::resolve_local_datetime(tz, candidate, preference) {
                self.set(utc);
                return Ok(utc);
            }
        }
        Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("unable to resolve local time {local} in {tz}"),
        ))
    }
}

impl Clock for SimClock {
    fn now_utc(&self) -> DateTime<Utc> {
        *self.now.lock().expect("sim clock mutex poisoned")
    }
}
