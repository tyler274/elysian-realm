//! Zero-`kani::assume` Kani proofs for `elysian-dogfood-telemetry` (`DAB-1484`).

use crate::event::outbound_write_allowed;
use crate::redact::{MAX_TELEMETRY_TEXT_BYTES, telemetry_text_len_ok};

#[kani::proof]
fn kani_outbound_write_hard_blocked_in_shadow() {
    let shadow_mode: bool = kani::any();
    let transport_enabled: bool = kani::any();
    let allowed = outbound_write_allowed(shadow_mode, transport_enabled);
    assert_eq!(allowed, !shadow_mode && transport_enabled);
    if shadow_mode {
        assert!(!allowed);
    }
}

#[kani::proof]
fn kani_telemetry_text_len_bound_exact() {
    let len: usize = kani::any();
    assert_eq!(telemetry_text_len_ok(len), len <= MAX_TELEMETRY_TEXT_BYTES);
}
