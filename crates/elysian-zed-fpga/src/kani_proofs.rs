//! Zero-assumption Kani harnesses for `elysian-zed-fpga`.

use crate::extension::{ExtensionCapability, is_capability_allowed};
use crate::latch::{ExtensionPhase, MAX_EXT_EPOCH, pack_ext_state, unpack_ext_state};

#[kani::proof]
fn kani_sandbox_rejects_forbidden_caps() {
    assert!(!is_capability_allowed(
        ExtensionCapability::AmbientEnvSecrets
    ));
    assert!(!is_capability_allowed(
        ExtensionCapability::UnrestrictedHostFs
    ));
    assert!(!is_capability_allowed(
        ExtensionCapability::ArbitraryShellExec
    ));
    assert!(is_capability_allowed(ExtensionCapability::ReadProjectFiles));
}

#[kani::proof]
fn kani_extension_latch_pack_unpack_and_absorbing() {
    let epoch: u64 = kani::any();
    let cur_raw: u8 = kani::any();
    let next_raw: u8 = kani::any();
    if let Some(cur) = ExtensionPhase::from_u8(cur_raw) {
        let packed = pack_ext_state(epoch, cur);
        let unpacked = unpack_ext_state(packed).expect("valid phase must unpack");
        let expected_epoch = if epoch > MAX_EXT_EPOCH {
            MAX_EXT_EPOCH
        } else {
            epoch
        };
        assert_eq!(unpacked.epoch, expected_epoch);
        assert_eq!(unpacked.phase, cur);
        if let Some(next) = ExtensionPhase::from_u8(next_raw) {
            if cur.is_absorbing() {
                assert!(!cur.can_transition_to(next));
            }
            if cur == ExtensionPhase::Unloaded && next == ExtensionPhase::Active {
                assert!(!cur.can_transition_to(next));
            }
        }
    }
}
