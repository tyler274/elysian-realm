//! Zero-assumption Kani harnesses for `elysian-eda-lsp`.

use crate::latch::{LspQueryPhase, MAX_LSP_EPOCH, pack_lsp_state, unpack_lsp_state};
use crate::query::is_cache_entry_fresh;

#[kani::proof]
fn kani_cache_rejects_stale_revision() {
    let entry_rev: u64 = kani::any();
    let current_rev: u64 = kani::any();
    let fresh = is_cache_entry_fresh(entry_rev, current_rev);
    assert_eq!(fresh, entry_rev >= current_rev);
}

#[kani::proof]
fn kani_lsp_latch_absorbing_and_pack_roundtrip() {
    let epoch: u64 = kani::any();
    let cur_raw: u8 = kani::any();
    let next_raw: u8 = kani::any();
    if let Some(cur) = LspQueryPhase::from_u8(cur_raw) {
        let packed = pack_lsp_state(epoch, cur);
        let unpacked = unpack_lsp_state(packed).expect("valid phase must unpack");
        let expected_epoch = if epoch > MAX_LSP_EPOCH {
            MAX_LSP_EPOCH
        } else {
            epoch
        };
        assert_eq!(unpacked.epoch, expected_epoch);
        assert_eq!(unpacked.phase, cur);
        if let Some(next) = LspQueryPhase::from_u8(next_raw) {
            if cur.is_absorbing() {
                assert!(!cur.can_transition_to(next));
            }
            if cur == LspQueryPhase::Idle && next == LspQueryPhase::Ready {
                assert!(!cur.can_transition_to(next));
            }
        }
    }
}
