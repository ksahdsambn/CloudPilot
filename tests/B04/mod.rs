//! Stage B task B04 integration test suite (`CF-01`, `JOB-02`).
//!
//! Covers:
//! - Ported CloudFuse upstream cron tests (upgraded to IANA timezones)
//! - Standard 5-field cron syntax & validation
//! - IANA timezone validation (rejecting fixed offsets like `UTC+8`)
//! - Next-5 execution preview returning UTC & localized timestamps (`NextFirePreview`)
//! - DST spring-forward skip (`LocalResult::None`) & fall-back single-fire (`LocalResult::Ambiguous`)
//! - Month-boundary (day 31) & leap-year (Feb 29, including 2096 -> 2104 century skip)
//! - Missed-window evaluation (`evaluate_misfire` 600s coalescing vs skip+alert)
//! - Destruction (`ExpireDestroy`) missed-window safety (`NeedsManualReview` + re-notice, never back-delete)
//! - Crash-recovery deterministic dedup trigger key `(rule_id, rule_version, target_id, scheduled_utc)`

use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use cp_core::{DestructionState, InstanceId, ScheduleActionKind, ScheduleId};
use cp_domain::schedule::cron::{
    evaluate_cron_misfire, evaluate_misfire, last_occurrence_within, next_occurrences,
    preview_next_5, preview_next_fires, reconstruct_trigger_key, recover_cron_trigger,
    recover_oneshot_trigger, validate, validate_cron_expr, validate_iana_timezone, MisfireDecision,
    RecoveryTriggerAction, DEFAULT_MISFIRE_WINDOW_SECONDS,
};
use std::collections::HashSet;
use uuid::Uuid;

fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, ss).unwrap()
}

#[test]
fn b04_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

// ============================================================================
// 1. Ported CloudFuse upstream tests (upgraded to IANA timezones)
// ============================================================================

#[test]
fn upstream_validates_five_fields() {
    assert!(validate("0 9 * * *").is_ok());
    assert!(validate("*/5 * * * *").is_ok());
    assert!(validate("0 9 * *").is_err());
    assert!(validate("").is_err());
    assert!(validate("nonsense here now please").is_err());
}

#[test]
fn upstream_next_occurrences_respect_local_timezone() {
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
fn upstream_last_occurrence_within_window() {
    // Shanghai 09:05, cron 09:00 -> triggered 5 minutes ago
    let now = 1_796_864_400_000 + 5 * 60_000;
    let hit = last_occurrence_within("0 9 * * *", "Asia/Shanghai", now, 10 * 60_000);
    assert_eq!(hit, Some(1_796_864_400_000));

    // Narrow window to 4 minutes -> out of window
    assert!(last_occurrence_within("0 9 * * *", "Asia/Shanghai", now, 4 * 60_000).is_none());
}

#[test]
fn upstream_invalid_expression_yields_none() {
    assert!(last_occurrence_within("bogus", "Asia/Shanghai", 1_796_864_400_000, 600_000).is_none());
    assert!(next_occurrences("bogus", "Asia/Shanghai", 1_796_864_400_000, 3).is_empty());
}

// ============================================================================
// 2. Standard 5-field Cron validation & IANA timezone enforcement
// ============================================================================

#[test]
fn cron_validation_handles_ranges_steps_lists_and_names() {
    assert!(validate_cron_expr("  15,45 8-18/2 * JAN-DEC MON-FRI ").is_ok());
    assert!(validate_cron_expr("0 0 1 * 0,7").is_ok());
    assert!(validate_cron_expr("0 12 * * FRI-SUN").is_ok());
    assert!(validate_cron_expr("0 0 29 2 *").is_ok());

    // Reject 6-field, 4-field, out-of-range, zero step, malformed lists
    for bad in [
        "",
        "   ",
        "* * * *",
        "0 * * * * *",
        "60 * * * *",
        "0 24 * * *",
        "0 0 0 * *",
        "0 0 32 * *",
        "0 0 * 13 *",
        "0 0 * * 8",
        "*/0 * * * *",
        "*/61 * * * *",
        "0 10-5 * * *",
        "1,,2 * * * *",
        "0 0 * * foo",
    ] {
        assert!(
            validate_cron_expr(bad).is_err(),
            "expected cron '{bad}' to be rejected"
        );
    }
}

#[test]
fn iana_timezone_validation_rejects_fixed_offsets_and_invalid_names() {
    assert!(validate_iana_timezone("UTC").is_ok());
    assert!(validate_iana_timezone("Asia/Shanghai").is_ok());
    assert!(validate_iana_timezone("America/New_York").is_ok());
    assert!(validate_iana_timezone("Europe/London").is_ok());
    assert!(validate_iana_timezone("Australia/Lord_Howe").is_ok());

    for invalid in ["UTC+8", "GMT+08:00", "+08:00", "CST", "Mars/Olympus", ""] {
        assert!(
            validate_iana_timezone(invalid).is_err(),
            "expected timezone '{invalid}' to be rejected"
        );
        assert!(
            preview_next_5("0 9 * * *", invalid, utc(2026, 1, 1, 0, 0, 0)).is_err(),
            "preview should reject invalid timezone '{invalid}'"
        );
    }
}

#[test]
fn dom_and_dow_combine_with_standard_cron_or_semantics() {
    // 15th of month OR Monday at 09:00 UTC
    // 2026-06-15 is Monday (both match); 2026-06-22 is Monday (DOW); 2026-07-15 is Wednesday (DOM)
    let preview = preview_next_fires("0 9 15 * 1", "UTC", utc(2026, 6, 14, 0, 0, 0), 5).unwrap();
    assert_eq!(
        preview.next_runs_utc,
        vec![
            utc(2026, 6, 15, 9, 0, 0),
            utc(2026, 6, 22, 9, 0, 0),
            utc(2026, 6, 29, 9, 0, 0),
            utc(2026, 7, 6, 9, 0, 0),
            utc(2026, 7, 13, 9, 0, 0),
        ]
    );

    // Next preview from July 14 hits July 15 (DOM=15, Wednesday)
    let july = preview_next_fires("0 9 15 * 1", "UTC", utc(2026, 7, 14, 0, 0, 0), 2).unwrap();
    assert_eq!(july.next_runs_utc[0], utc(2026, 7, 15, 9, 0, 0));
}

// ============================================================================
// 3. Next-5 execution preview (UTC + localized timestamps)
// ============================================================================

#[test]
fn next_5_preview_returns_utc_and_localized_timestamps() {
    // 2026-01-15T00:00:00Z == 2026-01-15 08:00:00+08:00 in Asia/Shanghai
    let preview = preview_next_5("30 9 * * *", "Asia/Shanghai", utc(2026, 1, 15, 0, 0, 0)).unwrap();
    assert_eq!(preview.timezone, "Asia/Shanghai");
    assert_eq!(preview.occurrences.len(), 5);
    assert_eq!(preview.next_runs_utc.len(), 5);
    assert_eq!(preview.next_runs_local.len(), 5);

    assert_eq!(preview.next_runs_utc[0], utc(2026, 1, 15, 1, 30, 0));
    assert_eq!(preview.next_runs_local[0], "2026-01-15T09:30:00+08:00");
    assert_eq!(preview.next_runs_utc[4], utc(2026, 1, 19, 1, 30, 0));
    assert_eq!(preview.next_runs_local[4], "2026-01-19T09:30:00+08:00");

    for occ in &preview.occurrences {
        let parsed = DateTime::parse_from_rfc3339(&occ.local_rfc3339).unwrap();
        assert_eq!(parsed.with_timezone(&Utc), occ.scheduled_utc);
        assert!(!occ.dst_ambiguous);
    }
}

// ============================================================================
// 4. DST transitions (Spring-forward skip & Fall-back single-fire)
// ============================================================================

#[test]
fn dst_spring_forward_skips_nonexistent_local_times() {
    // America/New_York springs forward on 2026-03-08 at 02:00 EST -> 03:00 EDT.
    // Local 02:30 does NOT exist on 2026-03-08.
    let preview =
        preview_next_5("30 2 * * *", "America/New_York", utc(2026, 3, 7, 0, 0, 0)).unwrap();

    assert_eq!(
        preview.next_runs_utc,
        vec![
            utc(2026, 3, 7, 7, 30, 0), // 02:30-05:00 (EST)
            // 2026-03-08 02:30 skipped!
            utc(2026, 3, 9, 6, 30, 0),  // 02:30-04:00 (EDT)
            utc(2026, 3, 10, 6, 30, 0), // 02:30-04:00 (EDT)
            utc(2026, 3, 11, 6, 30, 0), // 02:30-04:00 (EDT)
            utc(2026, 3, 12, 6, 30, 0), // 02:30-04:00 (EDT)
        ]
    );
    assert_eq!(preview.next_runs_local[0], "2026-03-07T02:30:00-05:00");
    assert_eq!(preview.next_runs_local[1], "2026-03-09T02:30:00-04:00");
    assert!(
        preview
            .dst_notes
            .iter()
            .any(|n| n.contains("2026-03-08 02:30:00")),
        "expected spring-forward skip note, got {:?}",
        preview.dst_notes
    );
}

#[test]
fn dst_spring_forward_every_30_minutes_jumps_across_gap() {
    // 2026-03-08T06:00:00Z == 2026-03-08 01:00:00-05:00
    let preview =
        preview_next_5("*/30 * * * *", "America/New_York", utc(2026, 3, 8, 6, 0, 0)).unwrap();
    assert_eq!(
        preview.next_runs_local,
        vec![
            "2026-03-08T01:30:00-05:00", // 06:30 UTC
            // 02:00 and 02:30 do not exist
            "2026-03-08T03:00:00-04:00", // 07:00 UTC
            "2026-03-08T03:30:00-04:00", // 07:30 UTC
            "2026-03-08T04:00:00-04:00", // 08:00 UTC
            "2026-03-08T04:30:00-04:00", // 08:30 UTC
        ]
    );
}

#[test]
fn dst_fall_back_ambiguous_time_fires_only_once() {
    // America/New_York falls back on 2026-11-01 at 02:00 EDT -> 01:00 EST.
    // 01:30 local occurs at 05:30 UTC (-04:00) AND 06:30 UTC (-05:00).
    // Must fire ONLY ONCE at 05:30 UTC!
    let preview =
        preview_next_5("30 1 * * *", "America/New_York", utc(2026, 10, 31, 0, 0, 0)).unwrap();

    assert_eq!(
        preview.next_runs_utc,
        vec![
            utc(2026, 10, 31, 5, 30, 0), // 01:30-04:00
            utc(2026, 11, 1, 5, 30, 0),  // 01:30-04:00 (earliest ONLY!)
            utc(2026, 11, 2, 6, 30, 0),  // 01:30-05:00 (25 hours later)
            utc(2026, 11, 3, 6, 30, 0),
            utc(2026, 11, 4, 6, 30, 0),
        ]
    );
    assert!(!preview.occurrences[0].dst_ambiguous);
    assert!(preview.occurrences[1].dst_ambiguous);
    assert_eq!(preview.next_runs_local[1], "2026-11-01T01:30:00-04:00");
    assert_eq!(preview.next_runs_local[2], "2026-11-02T01:30:00-05:00");

    // Starting inside the SECOND pass (06:15 UTC == 01:15-05:00) must NOT fire 01:30-05:00 again!
    let from_second_pass =
        preview_next_5("30 1 * * *", "America/New_York", utc(2026, 11, 1, 6, 15, 0)).unwrap();
    assert_eq!(
        from_second_pass.next_runs_utc[0],
        utc(2026, 11, 2, 6, 30, 0)
    );
}

#[test]
fn dst_fall_back_every_30_minutes_no_double_fire_and_backward_lookup_accurate() {
    // 2026-11-01T04:30:00Z == 2026-11-01 00:30:00-04:00
    let preview = preview_next_5(
        "*/30 * * * *",
        "America/New_York",
        utc(2026, 11, 1, 4, 0, 0),
    )
    .unwrap();
    assert_eq!(
        preview.next_runs_local,
        vec![
            "2026-11-01T00:30:00-04:00", // 04:30 UTC
            "2026-11-01T01:00:00-04:00", // 05:00 UTC (only once)
            "2026-11-01T01:30:00-04:00", // 05:30 UTC (only once)
            // second 01:00 (-05:00) & 01:30 (-05:00) MUST be skipped!
            "2026-11-01T02:00:00-05:00", // 07:00 UTC
            "2026-11-01T02:30:00-05:00", // 07:30 UTC
        ]
    );

    // Backward lookup at 06:05 UTC (01:05 EST, second pass) for "30 1 * * *"
    // must still locate 05:30 UTC (01:30 EDT, 35 minutes earlier), NOT Oct 31!
    let cron = validate_cron_expr("30 1 * * *").unwrap();
    let tz = validate_iana_timezone("America/New_York").unwrap();
    let prev = cron
        .previous_occurrence(tz, utc(2026, 11, 1, 6, 5, 0))
        .unwrap();
    assert_eq!(prev.scheduled_utc, utc(2026, 11, 1, 5, 30, 0));

    // Backward lookup at 06:35 UTC (01:35 EST) must STILL return 05:30 UTC (65m ago),
    // confirming 01:30 EST (06:30 UTC) did NOT fire a second time.
    let prev_after_second = cron
        .previous_occurrence(tz, utc(2026, 11, 1, 6, 35, 0))
        .unwrap();
    assert_eq!(prev_after_second.scheduled_utc, utc(2026, 11, 1, 5, 30, 0));
}

#[test]
fn dst_half_hour_shift_lord_howe() {
    // Australia/Lord_Howe shifts 30 minutes (+10:30 <-> +11:00).
    // 2026-10-04 springs forward 02:00+10:30 -> 02:30+11:00 (02:15 does not exist).
    let preview = preview_next_5(
        "15 2 * * *",
        "Australia/Lord_Howe",
        utc(2026, 10, 2, 12, 0, 0),
    )
    .unwrap();
    assert_eq!(preview.next_runs_local[0], "2026-10-03T02:15:00+10:30");
    // 2026-10-04 02:15 skipped!
    assert_eq!(preview.next_runs_local[1], "2026-10-05T02:15:00+11:00");
}

// ============================================================================
// 5. Month-boundary & leap-year handling
// ============================================================================

#[test]
fn month_boundary_31st_skips_shorter_months() {
    let preview = preview_next_5("0 0 31 * *", "UTC", utc(2026, 1, 30, 0, 0, 0)).unwrap();
    assert_eq!(
        preview.next_runs_utc,
        vec![
            utc(2026, 1, 31, 0, 0, 0),
            utc(2026, 3, 31, 0, 0, 0),
            utc(2026, 5, 31, 0, 0, 0),
            utc(2026, 7, 31, 0, 0, 0),
            utc(2026, 8, 31, 0, 0, 0),
        ]
    );
}

#[test]
fn leap_year_feb_29_and_century_skip_handled_cleanly() {
    let preview = preview_next_5("0 12 29 2 *", "UTC", utc(2024, 1, 1, 0, 0, 0)).unwrap();
    assert_eq!(
        preview.next_runs_utc,
        vec![
            utc(2024, 2, 29, 12, 0, 0),
            utc(2028, 2, 29, 12, 0, 0),
            utc(2032, 2, 29, 12, 0, 0),
            utc(2036, 2, 29, 12, 0, 0),
            utc(2040, 2, 29, 12, 0, 0),
        ]
    );

    // Year 2100 is NOT a leap year; 2096-02-29 must jump 8 years to 2104-02-29.
    let century = preview_next_fires("0 12 29 2 *", "UTC", utc(2096, 3, 1, 0, 0, 0), 2).unwrap();
    assert_eq!(
        century.next_runs_utc,
        vec![utc(2104, 2, 29, 12, 0, 0), utc(2108, 2, 29, 12, 0, 0)]
    );

    // Impossible date Feb 31 terminates cleanly with empty preview.
    let impossible = preview_next_5("0 0 31 2 *", "UTC", utc(2026, 1, 1, 0, 0, 0)).unwrap();
    assert!(impossible.occurrences.is_empty());
}

// ============================================================================
// 6. Missed-window compensation & destruction-misfire safety
// ============================================================================

#[test]
fn misfire_coalesces_within_600s_and_skips_with_alert_past_600s_for_non_destructive() {
    assert_eq!(DEFAULT_MISFIRE_WINDOW_SECONDS, 600);
    let scheduled = utc(2026, 5, 10, 10, 0, 0);

    // Before due time -> NotDue
    let not_due = evaluate_misfire(
        ScheduleActionKind::Start,
        scheduled,
        utc(2026, 5, 10, 9, 59, 0),
        None,
        None,
    );
    assert_eq!(not_due.decision, MisfireDecision::NotDue);

    // Within 600s (exactly 600s inclusive) -> CoalesceExecuteOne, no alert
    let at_boundary = evaluate_misfire(
        ScheduleActionKind::Stop,
        scheduled,
        utc(2026, 5, 10, 10, 10, 0),
        None,
        None,
    );
    assert_eq!(at_boundary.decision, MisfireDecision::CoalesceExecuteOne);
    assert_eq!(at_boundary.elapsed_seconds, 600);
    assert!(!at_boundary.requires_alert);

    // Beyond 600s (601s) -> SkipAndAlert
    let skipped = evaluate_misfire(
        ScheduleActionKind::Stop,
        scheduled,
        utc(2026, 5, 10, 10, 10, 1),
        None,
        None,
    );
    assert_eq!(skipped.decision, MisfireDecision::SkipAndAlert);
    assert!(skipped.requires_alert);
    assert!(!skipped.requires_re_notice);

    // Multiple missed cron triggers within 600s coalesce into 1 execution
    let coalesced = evaluate_cron_misfire(
        "*/2 * * * *",
        "UTC",
        ScheduleActionKind::RotateIp,
        utc(2026, 5, 10, 10, 7, 0),
        None,
        Some(utc(2026, 5, 10, 10, 0, 0)),
    )
    .unwrap()
    .unwrap();
    assert_eq!(coalesced.decision, MisfireDecision::CoalesceExecuteOne);
    assert_eq!(coalesced.scheduled_utc, utc(2026, 5, 10, 10, 6, 0));
    assert_eq!(coalesced.missed_occurrences_coalesced, 3); // 10:02, 10:04, 10:06 -> 1 execution
}

#[test]
fn expire_destroy_missed_window_transitions_to_needs_manual_review_never_back_deletes() {
    let scheduled = utc(2026, 5, 10, 10, 0, 0);

    // Within 600s window: only enters guarded pre-notice/countdown flow (NEVER direct delete)
    let within = evaluate_misfire(
        ScheduleActionKind::ExpireDestroy,
        scheduled,
        utc(2026, 5, 10, 10, 5, 0),
        None,
        None,
    );
    assert_eq!(within.decision, MisfireDecision::ProceedWithinWindow);
    assert_eq!(
        within.destruction_state,
        Some(DestructionState::PendingPreNotice)
    );

    // Missed execution window (> 600s): MUST transition to NeedsManualReview + re-notice!
    let missed = evaluate_misfire(
        ScheduleActionKind::ExpireDestroy,
        scheduled,
        utc(2026, 5, 10, 10, 10, 1),
        None,
        None,
    );
    assert_eq!(missed.decision, MisfireDecision::NeedsManualReview);
    assert!(missed.requires_alert);
    assert!(missed.requires_re_notice);
    assert_eq!(
        missed.destruction_state,
        Some(DestructionState::WaitingManualVerification)
    );

    // Verify cron misfire path also enforces NeedsManualReview for ExpireDestroy
    let cron_missed = evaluate_cron_misfire(
        "0 10 * * *",
        "America/New_York",
        ScheduleActionKind::ExpireDestroy,
        utc(2026, 5, 10, 14, 30, 0), // 10:30 EDT (30m late)
        None,
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(cron_missed.decision, MisfireDecision::NeedsManualReview);
    assert!(cron_missed.requires_re_notice);
    assert_eq!(
        cron_missed.destruction_state,
        Some(DestructionState::WaitingManualVerification)
    );
}

// ============================================================================
// 7. Crash recovery deterministic dedup trigger keys
// ============================================================================

#[test]
fn crash_recovery_reconstructs_deterministic_dedup_key_without_duplicate_fires() {
    let rule_id = ScheduleId::from(Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888));
    let target_id = InstanceId::from(Uuid::from_u128(0xaaaa_bbbb_cccc_dddd_eeee_ffff_0000_1111));
    let scheduled = utc(2026, 11, 1, 5, 30, 0); // 2026-11-01 01:30 EDT (fall-back)

    let k1 = reconstruct_trigger_key(rule_id, 1, target_id, scheduled);
    let k2 = reconstruct_trigger_key(rule_id, 1, target_id, scheduled);
    assert_eq!(k1, k2);
    assert_eq!(k1.to_dedupe_key(), k2.to_dedupe_key());
    assert_eq!(k1.to_digest_hex(), k2.to_digest_hex());

    // Bumping rule_version or changing target_id produces a distinct dedupe key.
    let k_v2 = reconstruct_trigger_key(rule_id, 2, target_id, scheduled);
    assert_ne!(k1.to_dedupe_key(), k_v2.to_dedupe_key());

    // Simulate crash at 01:31 EDT, restart #1 at 01:35 EDT (within 10m window)
    let mut persisted_keys = HashSet::new();
    let first_recovery = recover_cron_trigger(
        rule_id,
        1,
        target_id,
        "30 1 * * *",
        "America/New_York",
        ScheduleActionKind::Stop,
        utc(2026, 11, 1, 5, 35, 0),
        None,
        None,
        &persisted_keys,
    )
    .unwrap();

    let dispatched_key = match first_recovery {
        RecoveryTriggerAction::Execute {
            trigger_key,
            dedupe_key,
            misfire,
        } => {
            assert_eq!(trigger_key.scheduled_utc, scheduled);
            assert_eq!(misfire.decision, MisfireDecision::CoalesceExecuteOne);
            dedupe_key
        }
        other => panic!("expected Execute on first recovery, got {other:?}"),
    };
    persisted_keys.insert(dispatched_key);

    // Simulate crash #2 and restart during the SECOND pass of fall-back (01:32 EST == 06:32 UTC):
    // must reconstruct the exact same key (05:30 UTC) and deduplicate!
    let second_recovery = recover_cron_trigger(
        rule_id,
        1,
        target_id,
        "30 1 * * *",
        "America/New_York",
        ScheduleActionKind::Stop,
        utc(2026, 11, 1, 6, 32, 0),
        None,
        None,
        &persisted_keys,
    )
    .unwrap();

    match second_recovery {
        RecoveryTriggerAction::AlreadyDispatched { trigger_key, .. } => {
            assert_eq!(trigger_key.scheduled_utc, scheduled);
        }
        other => panic!("expected AlreadyDispatched on duplicate recovery, got {other:?}"),
    }

    // One-shot ExpireDestroy crash recovery after >10m downtime -> NeedsManualReview
    let expiry_recovery = recover_oneshot_trigger(
        rule_id,
        3,
        target_id,
        utc(2026, 11, 1, 5, 0, 0),
        ScheduleActionKind::ExpireDestroy,
        utc(2026, 11, 1, 5, 20, 0), // 20 minutes late
        None,
        None,
        &HashSet::new(),
    );
    match expiry_recovery {
        RecoveryTriggerAction::NeedsManualReview { misfire, .. } => {
            assert!(misfire.requires_re_notice);
            assert_eq!(
                misfire.destruction_state,
                Some(DestructionState::WaitingManualVerification)
            );
        }
        other => panic!("expected NeedsManualReview for overdue ExpireDestroy, got {other:?}"),
    }
}

// Keep unused NaiveDate import clean if needed; validate leap-day helper directly
#[test]
fn leap_day_naive_date_alignment() {
    assert!(NaiveDate::from_ymd_opt(2024, 2, 29).is_some());
    assert!(NaiveDate::from_ymd_opt(2100, 2, 29).is_none());
}
