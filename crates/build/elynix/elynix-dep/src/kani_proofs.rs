//! Bounded zero-`kani::assume` Kani verification harnesses for `elynix-dep`.

use crate::latch::{DEP_EPOCH_MASK, pack_dep_epoch, unpack_dep_epoch};
use crate::qtt::{MAX_NBE_STEPS, Multiplicity, StepBudget};

fn any_mult() -> Multiplicity {
    match kani::any::<u8>() % 3 {
        0 => Multiplicity::Zero,
        1 => Multiplicity::One,
        _ => Multiplicity::Omega,
    }
}

#[kani::proof]
fn kani_qtt_semiring_laws() {
    let a = any_mult();
    let b = any_mult();
    let c = any_mult();

    // Commutativity and identity of addition and multiplication.
    assert_eq!(a.add(b), b.add(a));
    assert_eq!(a.mul(b), b.mul(a));
    assert_eq!(a.add(Multiplicity::Zero), a);
    assert_eq!(a.mul(Multiplicity::One), a);
    assert_eq!(a.mul(Multiplicity::Zero), Multiplicity::Zero);

    // Associativity.
    assert_eq!(a.add(b).add(c), a.add(b.add(c)));
    assert_eq!(a.mul(b).mul(c), a.mul(b.mul(c)));
}

#[kani::proof]
fn kani_qtt_allows_usage_soundness() {
    let decl = any_mult();
    let used = any_mult();
    let ok = decl.allows_usage(used);
    match decl {
        Multiplicity::Zero => assert_eq!(ok, used == Multiplicity::Zero),
        Multiplicity::One => assert_eq!(ok, used == Multiplicity::One),
        Multiplicity::Omega => {
            assert!(ok);
        }
    }
}

#[kani::proof]
fn kani_dep_epoch_pack_unpack_round_trip() {
    let rev: u32 = kani::any();
    let hits: u32 = kani::any();
    let faulted: bool = kani::any();
    let raw = pack_dep_epoch(rev, hits, faulted);
    let (r2, h2, f2) = unpack_dep_epoch(raw);
    assert_eq!(r2, rev & DEP_EPOCH_MASK);
    assert_eq!(h2, hits);
    assert_eq!(f2, faulted);
}

#[kani::proof]
fn kani_step_budget_clamps_and_saturates() {
    let requested: usize = kani::any();
    let mut b = StepBudget::new(requested);
    assert!(b.limit() <= MAX_NBE_STEPS);
    assert_eq!(b.remaining(), b.limit());
    if b.limit() == 0 {
        assert!(!b.tick());
        assert_eq!(b.remaining(), 0);
    } else {
        let before = b.remaining();
        assert!(b.tick());
        assert_eq!(b.remaining(), before - 1);
    }
}
