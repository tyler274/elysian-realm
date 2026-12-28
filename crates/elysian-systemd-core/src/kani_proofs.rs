//! Unconstrained (assume-free) Kani harnesses for `elysian-systemd-core`.

use crate::UnitKind;
use crate::specifier::is_safe_specifier_value;
use crate::state::{ActiveState, JobEvent, JobState, UnitEvent, next_active_state, next_job_state};

const ALL_ACTIVE: [ActiveState; 6] = [
    ActiveState::Inactive,
    ActiveState::Activating,
    ActiveState::Active,
    ActiveState::Deactivating,
    ActiveState::Reloading,
    ActiveState::Failed,
];

const ALL_UNIT_EVENTS: [UnitEvent; 8] = [
    UnitEvent::Start,
    UnitEvent::Ready,
    UnitEvent::Reload,
    UnitEvent::ReloadDone,
    UnitEvent::Stop,
    UnitEvent::ExitedClean,
    UnitEvent::Failure,
    UnitEvent::ResetFailed,
];

const ALL_JOBS: [JobState; 5] = [
    JobState::Waiting,
    JobState::Running,
    JobState::Done,
    JobState::Failed,
    JobState::Canceled,
];

const ALL_JOB_EVENTS: [JobEvent; 4] = [
    JobEvent::Dispatch,
    JobEvent::Complete,
    JobEvent::Fail,
    JobEvent::Cancel,
];

#[kani::proof]
fn kani_job_terminal_states_absorbing() {
    for s in ALL_JOBS {
        for e in ALL_JOB_EVENTS {
            if s.is_terminal() {
                assert!(next_job_state(s, e).is_none());
            } else {
                let _ = next_job_state(s, e);
            }
        }
    }
}

#[kani::proof]
fn kani_failed_requires_start_or_reset() {
    for e in ALL_UNIT_EVENTS {
        let res = next_active_state(ActiveState::Failed, e);
        match e {
            UnitEvent::Start => assert_eq!(res, Some(ActiveState::Activating)),
            UnitEvent::ResetFailed => assert_eq!(res, Some(ActiveState::Inactive)),
            _ => {
                assert!(res.is_none());
            }
        }
    }
}

#[kani::proof]
fn kani_active_transitions_total_and_safe() {
    for s in ALL_ACTIVE {
        for e in ALL_UNIT_EVENTS {
            let res = next_active_state(s, e);
            if matches!(res, Some(ActiveState::Active)) {
                assert!(matches!(
                    (s, e),
                    (ActiveState::Activating, UnitEvent::Ready)
                        | (ActiveState::Reloading, UnitEvent::ReloadDone)
                ));
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_unit_kind_suffix_roundtrip() {
    for kind in UnitKind::ALL {
        let suffix = kind.suffix();
        assert!(suffix.starts_with('.'));
        assert_eq!(UnitKind::from_unit_name(suffix), Some(kind));
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_specifier_rejects_control_bytes() {
    let b: u8 = kani::any();
    let byte = b & 0x7f;
    let bytes = [byte];
    if let Ok(s) = core::str::from_utf8(&bytes) {
        if byte < 0x20 || byte == 0x7f || byte == b'\\' {
            assert!(!is_safe_specifier_value(s));
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_specifier_rejects_traversal() {
    assert!(!is_safe_specifier_value(".."));
    assert!(!is_safe_specifier_value("a/../b"));
    assert!(!is_safe_specifier_value("a\\b"));
    assert!(is_safe_specifier_value("alpha-01"));
}
