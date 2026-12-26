//! Zero-assumption Kani harnesses for `elysian-eda-view`.

use crate::latch::{MAX_VIEW_EPOCH, ViewportPhase, pack_view_state, unpack_view_state};
use crate::waveform::{ViewportWindow, sample_to_x_px};

#[kani::proof]
fn kani_viewport_math_bounded_px() {
    let start_ps: u64 = kani::any();
    let span_ps: u64 = kani::any();
    let width_px: u32 = kani::any();
    let offset_ps: u64 = kani::any();
    if span_ps > 0 && span_ps <= 1_024 && width_px > 0 && width_px <= 256 && offset_ps <= span_ps {
        if let Some(ts_ps) = start_ps.checked_add(offset_ps) {
            let win = ViewportWindow {
                start_ps,
                span_ps,
                width_px,
            };
            if let Some(x) = sample_to_x_px(win, ts_ps) {
                assert!(x < width_px);
            }
        }
    }
}

#[kani::proof]
fn kani_viewport_latch_absorbing_and_roundtrip() {
    let epoch: u64 = kani::any();
    let cur_raw: u8 = kani::any();
    let next_raw: u8 = kani::any();
    if let Some(cur) = ViewportPhase::from_u8(cur_raw) {
        let packed = pack_view_state(epoch, cur);
        let unpacked = unpack_view_state(packed).expect("valid phase must unpack");
        let expected_epoch = if epoch > MAX_VIEW_EPOCH {
            MAX_VIEW_EPOCH
        } else {
            epoch
        };
        assert_eq!(unpacked.epoch, expected_epoch);
        assert_eq!(unpacked.phase, cur);
        if let Some(next) = ViewportPhase::from_u8(next_raw) {
            if cur.is_absorbing() {
                assert!(!cur.can_transition_to(next));
            }
            if cur == ViewportPhase::Detached && next == ViewportPhase::Streaming {
                assert!(!cur.can_transition_to(next));
            }
        }
    }
}
