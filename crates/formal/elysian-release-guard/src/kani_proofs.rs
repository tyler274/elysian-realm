//! Zero-`kani::assume` bounded model-checking proofs for `elysian-release-guard`.

use crate::commits::{BumpKind, bump_core};
use crate::latch::{AtomicReleaseGateLatch, GateError, GatePhase};
use crate::semver::{SemVer, is_monotonic};

#[kani::proof]
fn kani_semver_precedence_antisymmetric() {
    let a = SemVer {
        major: kani::any(),
        minor: kani::any(),
        patch: kani::any(),
        prerelease: Vec::new(),
        build: Vec::new(),
    };
    let b = SemVer {
        major: kani::any(),
        minor: kani::any(),
        patch: kani::any(),
        prerelease: Vec::new(),
        build: Vec::new(),
    };
    if a < b {
        assert!(!(b < a));
        assert!(is_monotonic(&a, &b, false));
        assert!(!is_monotonic(&b, &a, false));
        assert!(is_monotonic(&a, &b, true));
    } else if a == b {
        assert!(is_monotonic(&a, &b, true));
        assert!(!is_monotonic(&a, &b, false));
    }
}

#[kani::proof]
fn kani_bump_core_strictly_advances_for_non_none() {
    let major: u64 = kani::any();
    let minor: u64 = kani::any();
    let patch: u64 = kani::any();
    let base = (major, minor, patch);
    let idx: u8 = kani::any();
    let bump = match idx & 3 {
        0 => BumpKind::None,
        1 => BumpKind::Patch,
        2 => BumpKind::Minor,
        _ => BumpKind::Major,
    };
    if let Some(next) = bump_core(major, minor, patch, bump) {
        if bump == BumpKind::None {
            assert!(next == base);
        } else {
            assert!(next > base);
            if bump == BumpKind::Major && major == 0 {
                assert!(next.0 == 0 && next.1 == minor + 1 && next.2 == 0);
            } else if bump == BumpKind::Major {
                assert!(next.0 == major + 1 && next.1 == 0 && next.2 == 0);
            }
        }
    }
}

#[kani::proof]
fn kani_latch_fail_absorbs_advance() {
    let latch = AtomicReleaseGateLatch::new();
    let _ = latch.latch_fail().unwrap();
    assert!(latch.snapshot().failed);
    assert_eq!(
        latch.advance(GatePhase::Init, GatePhase::Checking),
        Err(GateError::FailedLatched)
    );
}
