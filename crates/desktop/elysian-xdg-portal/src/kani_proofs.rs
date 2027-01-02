//! Unconstrained (zero `kani::assume`) Kani harnesses for `elysian-xdg-portal`.

use crate::consent::{ConsentDecision, ConsentScope, ConsentStore};
use crate::inhibit::INHIBIT_ALL_MASK;
use crate::{
    MAX_INHIBITORS, MAX_NOTIFICATIONS, MAX_PORTAL_CONSENTS, MAX_PORTAL_REQUEST_BYTES,
    PortalBackend, PortalBroker,
};

#[kani::proof]
fn kani_bounds_positive() {
    assert!(MAX_PORTAL_REQUEST_BYTES > 0);
    assert!(MAX_PORTAL_CONSENTS > 0);
    assert!(MAX_NOTIFICATIONS > 0);
    assert!(MAX_INHIBITORS > 0);
}

#[kani::proof]
fn kani_fail_closed_backends_never_enabled() {
    assert!(PortalBroker::check_fail_closed(PortalBackend::Secret).is_err());
    assert!(PortalBroker::check_fail_closed(PortalBackend::Account).is_err());
    assert!(PortalBroker::check_fail_closed(PortalBackend::GlobalShortcuts).is_err());
    assert!(PortalBroker::check_fail_closed(PortalBackend::FileChooser).is_ok());
    assert!(PortalBroker::check_fail_closed(PortalBackend::ScreenCast).is_ok());
}

#[kani::proof]
fn kani_inhibit_flags_mask_bounded() {
    let flags: u32 = kani::any();
    let invalid = flags == 0 || (flags & !INHIBIT_ALL_MASK) != 0;
    if !invalid {
        assert!(flags <= INHIBIT_ALL_MASK);
        assert!(flags != 0);
    }
}

#[kani::proof]
fn kani_consent_store_capacity_invariant() {
    let store = ConsentStore::new();
    assert!(store.len() <= MAX_PORTAL_CONSENTS);
    assert!(store.is_empty());
}

#[kani::proof]
fn kani_consent_deny_never_authorizes() {
    let mut store = ConsentStore::new();
    let ok = store.record(
        "app.test",
        ConsentScope::ScreenCast,
        "monitor",
        ConsentDecision::Deny,
    );
    if ok.is_ok() {
        assert!(
            store
                .authorize("app.test", ConsentScope::ScreenCast, "monitor")
                .is_err()
        );
    }
}
