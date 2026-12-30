//! Bounded Kani/CBMC harnesses for `elysian-probe` (`0` `kani::assume`).

use crate::drivers::{MAX_SHIFT_BITS, decode_xvc_shift_header, encode_xvc_shift_header};
use crate::latch::{
    MAX_PROBE_EPOCH, MAX_PROBE_OWNER, ProbeLatchState, pack_probe_word, unpack_probe_word,
};
use crate::tap::{SwdPort, SwdRequest, TapState, tap_step};

#[kani::proof]
fn proof_tap_five_tms_ones_always_resets() {
    let raw: u8 = kani::any::<u8>() & 0x0F;
    let start = match raw {
        0 => TapState::TestLogicReset,
        1 => TapState::RunTestIdle,
        2 => TapState::SelectDrScan,
        3 => TapState::CaptureDr,
        4 => TapState::ShiftDr,
        5 => TapState::Exit1Dr,
        6 => TapState::PauseDr,
        7 => TapState::Exit2Dr,
        8 => TapState::UpdateDr,
        9 => TapState::SelectIrScan,
        10 => TapState::CaptureIr,
        11 => TapState::ShiftIr,
        12 => TapState::Exit1Ir,
        13 => TapState::PauseIr,
        14 => TapState::Exit2Ir,
        _ => TapState::UpdateIr,
    };
    let s = tap_step(
        tap_step(tap_step(tap_step(tap_step(start, true), true), true), true),
        true,
    );
    assert!(s == TapState::TestLogicReset);
}

#[kani::proof]
fn proof_swd_request_round_trip() {
    let ap: bool = kani::any();
    let rnw: bool = kani::any();
    let addr: u8 = (kani::any::<u8>() & 0x03) << 2;
    let req = SwdRequest {
        port: if ap {
            SwdPort::AccessPort
        } else {
            SwdPort::DebugPort
        },
        is_read: rnw,
        addr,
    };
    let hdr = req.encode_header().unwrap();
    assert!(SwdRequest::decode_header(hdr) == Some(req));
    assert!(SwdRequest::decode_header(hdr ^ (1 << 5)).is_none());
}

#[kani::proof]
fn proof_xvc_header_bounds() {
    let bits: u32 = kani::any();
    if let Some(hdr) = encode_xvc_shift_header(bits) {
        assert!(bits >= 1 && bits <= MAX_SHIFT_BITS);
        let decoded = decode_xvc_shift_header(&hdr).unwrap();
        assert!(decoded.0 == bits);
        assert!(decoded.1 == bits.div_ceil(8) as usize);
    } else {
        assert!(bits == 0 || bits > MAX_SHIFT_BITS);
    }
}

#[kani::proof]
fn proof_probe_latch_word_round_trip() {
    let s_raw: u8 = kani::any::<u8>() % 3;
    let state = match s_raw {
        0 => ProbeLatchState::Idle,
        1 => ProbeLatchState::Owned,
        _ => ProbeLatchState::Faulted,
    };
    let owner: u8 = kani::any::<u8>() & MAX_PROBE_OWNER;
    let epoch: u64 = kani::any::<u64>() & MAX_PROBE_EPOCH;
    let word = pack_probe_word(state, owner, epoch);
    let (s2, o2, e2) = unpack_probe_word(word);
    assert!(s2 == state && o2 == owner && e2 == epoch);
}
