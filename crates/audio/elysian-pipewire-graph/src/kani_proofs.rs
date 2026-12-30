//! Zero-`kani::assume` Kani harnesses for `elysian-pipewire-graph`.

use crate::dll::{RATIO_MAX_Q16, RATIO_MIN_Q16, clamp_ratio_q16};
use crate::dsp::resample_phase_step_q16;
use crate::graph::{pack_node_activation, unpack_node_activation};

#[kani::proof]
fn kani_dll_ratio_clamped() {
    let raw: i64 = kani::any();
    let c = clamp_ratio_q16(raw);
    assert!(c >= RATIO_MIN_Q16 && c <= RATIO_MAX_Q16);
}

#[kani::proof]
fn kani_node_activation_roundtrip_and_fault_absorbing() {
    let faulted: bool = kani::any();
    let active: bool = kani::any();
    let epoch: u32 = kani::any();
    let word = pack_node_activation(faulted, active, epoch);
    assert_eq!(unpack_node_activation(word), (faulted, active, epoch));
    if faulted {
        let next = pack_node_activation(true, false, epoch.saturating_add(1));
        let (nf, na, _) = unpack_node_activation(next);
        assert!(nf && !na);
    }
}

#[kani::proof]
fn kani_resample_phase_step_nonzero() {
    let in_rate: u32 = kani::any();
    let out_rate: u32 = kani::any();
    if let Some(step) = resample_phase_step_q16(in_rate, out_rate) {
        assert!(step > 0);
    }
}
