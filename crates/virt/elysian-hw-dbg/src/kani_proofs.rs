//! Bounded Kani/CBMC harnesses for `elysian-hw-dbg` (`0` `kani::assume`).

use crate::discovery::{FrameReadbackRequest, MAX_FRAME_READBACK_BYTES, validate_frame_readback};
use crate::ila_vio::{
    DebugBusKind, IlaConfig, MAX_ILA_DEPTH, MAX_ILA_WIDTH, MIN_ILA_DEPTH, validate_ila_config,
};
use crate::latch::{DebugRunState, MAX_DBG_EPOCH, pack_debug_word, unpack_debug_word};

#[kani::proof]
fn proof_frame_readback_strictly_readonly_non_destructive() {
    let req = FrameReadbackRequest {
        frame_addr: kani::any(),
        byte_len: kani::any(),
        read_only: kani::any(),
        non_destructive: kani::any(),
    };
    if validate_frame_readback(&req) {
        assert!(req.read_only && req.non_destructive);
        assert!(req.frame_addr != u32::MAX);
        assert!(req.byte_len >= 4 && req.byte_len <= MAX_FRAME_READBACK_BYTES);
        assert!(req.byte_len % 4 == 0);
        assert!(
            req.frame_addr
                .checked_add((req.byte_len / 4) as u32)
                .is_some()
        );
    }
}

#[kani::proof]
fn proof_ila_config_bounds() {
    let cfg = IlaConfig {
        bus: DebugBusKind::Axi4Lite,
        depth: kani::any(),
        probe_width: kani::any(),
        trigger_value: kani::any(),
        trigger_mask: kani::any(),
    };
    if validate_ila_config(&cfg) {
        assert!(cfg.depth >= MIN_ILA_DEPTH && cfg.depth <= MAX_ILA_DEPTH);
        assert!(cfg.depth.is_power_of_two());
        assert!(cfg.probe_width >= 1 && cfg.probe_width <= MAX_ILA_WIDTH);
    }
}

#[kani::proof]
fn proof_debug_run_latch_word_round_trip() {
    let s_raw: u8 = kani::any::<u8>() % 5;
    let state = match s_raw {
        0 => DebugRunState::Halted,
        1 => DebugRunState::Running,
        2 => DebugRunState::Stepping,
        3 => DebugRunState::Triggered,
        _ => DebugRunState::Faulted,
    };
    let epoch: u64 = kani::any::<u64>() & MAX_DBG_EPOCH;
    let word = pack_debug_word(state, epoch);
    let (s2, e2) = unpack_debug_word(word);
    assert!(s2 == state && e2 == epoch);
}
