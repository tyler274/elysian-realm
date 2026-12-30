//! Zero-`kani::assume` bounded model-checking harnesses for `elysian-dogfood-harness`.

use crate::components::{ComponentProbe, ComponentStatus, DogfoodComponent, summarize_report};
use crate::policy::{FORBIDDEN_HOST_PREFIXES, has_path_prefix_boundary};
use crate::session::{
    DogfoodPhase, MAX_SESSION_EPOCH, can_transition_phase, pack_session_word, unpack_session_word,
};

#[kani::proof]
#[kani::unwind(10)]
fn kani_storage_prefix_prevents_sibling_escape() {
    let sep: u8 = kani::any();
    let cand = [b'/', b'a', b'/', b'b', sep, b'c'];
    let Ok(cand_str) = core::str::from_utf8(&cand) else {
        return;
    };
    let ok = has_path_prefix_boundary(cand_str, "/a/b");
    assert_eq!(ok, sep == b'/');
}

#[kani::proof]
#[kani::unwind(16)]
fn kani_forbidden_roots_rejected() {
    assert!(
        FORBIDDEN_HOST_PREFIXES
            .iter()
            .any(|p| has_path_prefix_boundary("/tmp/x", p))
    );
    assert!(
        FORBIDDEN_HOST_PREFIXES
            .iter()
            .any(|p| has_path_prefix_boundary("/rpool/x", p))
    );
    assert!(
        FORBIDDEN_HOST_PREFIXES
            .iter()
            .any(|p| has_path_prefix_boundary("/etc/nixos", p))
    );
    assert!(
        !FORBIDDEN_HOST_PREFIXES
            .iter()
            .any(|p| has_path_prefix_boundary("/agents/elysian/host/work", p))
    );
}

#[kani::proof]
fn kani_session_pack_unpack_roundtrip() {
    let tag: u8 = kani::any();
    let raw_epoch: u64 = kani::any();
    let epoch = raw_epoch & MAX_SESSION_EPOCH;
    if let Some(phase) = DogfoodPhase::from_raw(tag) {
        let word = pack_session_word(phase, epoch);
        let (decoded, decoded_epoch) = unpack_session_word(word);
        assert_eq!(decoded, Some(phase));
        assert_eq!(decoded_epoch, epoch);
    }
}

#[kani::proof]
fn kani_dogfood_session_absorbing_and_monotonic() {
    let from_raw: u8 = kani::any();
    let to_raw: u8 = kani::any();
    let (Some(from), Some(to)) = (
        DogfoodPhase::from_raw(from_raw),
        DogfoodPhase::from_raw(to_raw),
    ) else {
        return;
    };
    let ok = can_transition_phase(from, to);
    if from.is_terminal() {
        assert!(!ok);
    }
    if ok && !to.is_terminal() {
        assert!((to as u8) == (from as u8) + 1);
    }
}

#[kani::proof]
fn kani_report_never_marks_fail_or_blocked_as_pass() {
    let status_idx: u8 = kani::any();
    let status = match status_idx % 4 {
        0 => ComponentStatus::Pass,
        1 => ComponentStatus::HardwareBlocked,
        2 => ComponentStatus::EnvBlocked,
        _ => ComponentStatus::Fail,
    };
    let probes = [ComponentProbe {
        component: DogfoodComponent::CargoToolchain,
        status,
        requires_user_session: kani::any(),
    }];
    let rep = summarize_report(&probes).unwrap();
    assert_eq!(rep.total, 1);
    assert_eq!(
        rep.passed + rep.hardware_blocked + rep.env_blocked + rep.failed,
        1
    );
    assert_eq!(rep.core_toolchain_ready, status == ComponentStatus::Pass);
}
