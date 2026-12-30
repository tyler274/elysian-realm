//! Integration tests for `elysian-logind`.

use elysian_logind::{
    INHIBIT_SHUTDOWN, INHIBIT_SLEEP, InhibitorMode, LogindError, LogindManager, SessionKind,
    SessionState,
};

#[test]
fn seat_session_switch_lock_and_owner_checks() {
    let mut mgr = LogindManager::new();
    mgr.add_seat("seat0").unwrap();
    assert!(mgr.add_seat("BadSeat").is_err());

    let s1 = mgr.open_session(1000, "seat0", SessionKind::Tty).unwrap();
    let s2 = mgr
        .open_session(1001, "seat0", SessionKind::Graphical)
        .unwrap();

    mgr.activate_session(s1).unwrap();
    assert_eq!(mgr.session(s1).unwrap().state, SessionState::Active);

    mgr.activate_session(s2).unwrap();
    assert_eq!(mgr.session(s1).unwrap().state, SessionState::Online);
    assert_eq!(mgr.session(s2).unwrap().state, SessionState::Active);

    assert_eq!(
        mgr.set_locked(s1, 1001, false, true),
        Err(LogindError::PermissionDenied)
    );
    mgr.set_locked(s1, 1000, false, true).unwrap();
    assert!(mgr.session(s1).unwrap().locked);

    assert_eq!(
        mgr.terminate_session(s1, 1001, false),
        Err(LogindError::PermissionDenied)
    );
    mgr.terminate_session(s1, 0, true).unwrap();
    assert_eq!(mgr.session(s1).unwrap().state, SessionState::Closing);
    assert!(mgr.activate_session(s1).is_err());
}

#[test]
fn inhibitors_enforce_mask_and_ownership() {
    let mut mgr = LogindManager::new();
    assert_eq!(
        mgr.acquire_inhibitor(1000, 0, InhibitorMode::Block),
        Err(LogindError::InvalidInhibitMask)
    );
    assert_eq!(
        mgr.acquire_inhibitor(1000, 0x80, InhibitorMode::Block),
        Err(LogindError::InvalidInhibitMask)
    );
    let inh = mgr
        .acquire_inhibitor(1000, INHIBIT_SHUTDOWN, InhibitorMode::Block)
        .unwrap();
    assert!(mgr.is_blocked(INHIBIT_SHUTDOWN));
    assert!(!mgr.is_blocked(INHIBIT_SLEEP));
    assert_eq!(
        mgr.release_inhibitor(inh, 1001, false),
        Err(LogindError::PermissionDenied)
    );
    mgr.release_inhibitor(inh, 1000, false).unwrap();
    assert!(!mgr.is_blocked(INHIBIT_SHUTDOWN));
}
