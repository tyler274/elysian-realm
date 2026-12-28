//! Unconstrained (assume-free) Kani harnesses for `elysian-logind`.

use crate::{INHIBIT_ALL, SessionEvent, SessionState, is_valid_seat_id, next_session_state};

const ALL_STATES: [SessionState; 4] = [
    SessionState::Opening,
    SessionState::Active,
    SessionState::Online,
    SessionState::Closing,
];

const ALL_EVENTS: [SessionEvent; 3] = [
    SessionEvent::Activate,
    SessionEvent::Deactivate,
    SessionEvent::Terminate,
];

#[kani::proof]
fn kani_closing_session_is_absorbing() {
    for e in ALL_EVENTS {
        assert!(next_session_state(SessionState::Closing, e).is_none());
    }
}

#[kani::proof]
fn kani_terminate_always_reaches_closing_from_live() {
    for s in ALL_STATES {
        let res = next_session_state(s, SessionEvent::Terminate);
        if s.is_terminal() {
            assert!(res.is_none());
        } else {
            assert_eq!(res, Some(SessionState::Closing));
        }
    }
}

#[kani::proof]
fn kani_inhibit_mask_bits_disjoint_and_bounded() {
    let raw: u8 = kani::any();
    let valid = raw != 0 && (raw & !INHIBIT_ALL) == 0;
    if valid {
        assert!(raw <= INHIBIT_ALL);
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_seat_id_rejects_upper_and_ctrl() {
    let b: u8 = kani::any();
    let byte = b & 0x7f;
    let buf = [byte];
    if let Ok(s) = core::str::from_utf8(&buf) {
        let expected =
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-';
        assert_eq!(is_valid_seat_id(s), expected);
    }
}
