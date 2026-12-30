//! Bounded Kani model-checking harnesses for `elysian-sim` (zero `kani::assume`).

use crate::cancel::{CANCEL_BIT, MAX_PROGRESS_TICKS, SimCancelLatch};
use crate::logic::{Logic4, and4, nand4, nor4, not4, or4, resolve4, xor4};
use crate::sdf::{MAX_SDF_DELAY_PS, SdfDelay, TimingCorner};
use crate::trace::within_trace_byte_cap;

fn decode_logic4_total(b: u8) -> Logic4 {
    match b & 0x3 {
        0 => Logic4::Zero,
        1 => Logic4::One,
        2 => Logic4::X,
        _ => Logic4::Z,
    }
}

#[kani::proof]
fn kani_logic4_resolve_algebra() {
    let a = decode_logic4_total(kani::any::<u8>());
    let b = decode_logic4_total(kani::any::<u8>());
    let c = decode_logic4_total(kani::any::<u8>());

    assert_eq!(resolve4(a, Logic4::Z), a);
    assert_eq!(resolve4(Logic4::Z, a), a);
    assert_eq!(resolve4(a, a), a);
    assert_eq!(resolve4(a, Logic4::X), Logic4::X);
    assert_eq!(resolve4(a, b), resolve4(b, a));
    assert_eq!(resolve4(resolve4(a, b), c), resolve4(a, resolve4(b, c)));
}

#[kani::proof]
fn kani_logic4_demorgan_and_identities() {
    let a = decode_logic4_total(kani::any::<u8>());
    let b = decode_logic4_total(kani::any::<u8>());

    assert_eq!(nand4(a, b), or4(not4(a), not4(b)));
    assert_eq!(nor4(a, b), and4(not4(a), not4(b)));
    assert_eq!(and4(a, b), and4(b, a));
    assert_eq!(or4(a, b), or4(b, a));
    assert_eq!(xor4(a, b), xor4(b, a));
    assert_eq!(and4(a, Logic4::Zero), Logic4::Zero);
    assert_eq!(or4(a, Logic4::One), Logic4::One);
}

#[kani::proof]
fn kani_sdf_delay_monotonic_and_bounded() {
    let min_ps: u64 = kani::any();
    let typ_ps: u64 = kani::any();
    let max_ps: u64 = kani::any();

    match SdfDelay::new(min_ps, typ_ps, max_ps) {
        Ok(d) => {
            assert!(d.min_ps() <= d.typ_ps());
            assert!(d.typ_ps() <= d.max_ps());
            assert!(d.max_ps() <= MAX_SDF_DELAY_PS);
            assert_eq!(d.select(TimingCorner::Min), min_ps);
            assert_eq!(d.select(TimingCorner::Typ), typ_ps);
            assert_eq!(d.select(TimingCorner::Max), max_ps);
        }
        Err(_) => {
            assert!(min_ps > typ_ps || typ_ps > max_ps || max_ps > MAX_SDF_DELAY_PS);
        }
    }
}

#[kani::proof]
fn kani_trace_byte_cap_no_overflow() {
    let current: usize = kani::any();
    let added: usize = kani::any();
    let limit: usize = kani::any();

    if within_trace_byte_cap(current, added, limit) {
        assert!(current <= limit);
        assert!(added <= limit);
        assert!(current + added <= limit);
    }
}

#[kani::proof]
fn kani_cancel_latch_monotone_and_absorbing() {
    let latch = SimCancelLatch::new();
    assert!(!latch.is_cancelled());
    assert_eq!(latch.progress_ticks(), 0);
    assert_eq!(latch.record_tick(), Ok(1));
    assert!(latch.cancel());
    assert!(!latch.cancel());
    assert!(latch.is_cancelled());
    assert_eq!(latch.record_tick(), Err(crate::error::SimError::Cancelled));
    assert_eq!(MAX_PROGRESS_TICKS, CANCEL_BIT - 1);
}
