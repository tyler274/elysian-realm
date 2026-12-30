//! Zero-`kani::assume` bounded model-checking proofs for pure invariants in
//! `elysian-pytorch-cuda-conformance`.

use crate::allocator::{ALLOC_ALIGN_BYTES, can_coalesce_pair, round_up_block_size};
use crate::report::{MAX_PASS_RATE_BPS, check_monotonic_improvement, compute_pass_rate_bps};
use crate::streams::has_self_loop;

#[kani::proof]
fn kani_round_up_block_size_aligned_and_bounded() {
    let size: u64 = kani::any();
    match round_up_block_size(size) {
        None => {
            assert!(size == 0 || size > u64::MAX - (ALLOC_ALIGN_BYTES - 1));
        }
        Some(aligned) => {
            assert!(size > 0);
            assert!(aligned >= size);
            assert!(aligned % ALLOC_ALIGN_BYTES == 0);
            assert!(aligned - size < ALLOC_ALIGN_BYTES);
        }
    }
}

#[kani::proof]
fn kani_coalesce_pair_exact_adjacency() {
    let a_off: u64 = kani::any();
    let a_len: u64 = kani::any();
    let b_off: u64 = kani::any();
    let ok = can_coalesce_pair(a_off, a_len, b_off);
    if ok {
        assert!(a_len > 0);
        assert!(a_off.checked_add(a_len) == Some(b_off));
    } else {
        assert!(a_len == 0 || a_off.checked_add(a_len) != Some(b_off));
    }
}

#[kani::proof]
fn kani_pass_rate_and_monotonic_ratchet() {
    // Full unbounded cross-multiplication is proved for all `nat` in Verus
    // (`formal/verus/pytorch_cuda_conformance_invariants.rs`); Kani checks the
    // compiled Rust control-flow & arithmetic over full `u16` ranges with zero
    // `kani::assume`.
    let prev_p = u64::from(kani::any::<u16>());
    let prev_t = u64::from(kani::any::<u16>());
    let cur_p = u64::from(kani::any::<u16>());
    let cur_t = u64::from(kani::any::<u16>());

    let bps = compute_pass_rate_bps(cur_p, cur_t);
    assert!(bps <= MAX_PASS_RATE_BPS);
    if cur_t == 0 {
        assert!(bps == 0);
    }

    let ok = check_monotonic_improvement(prev_p, prev_t, cur_p, cur_t);
    if prev_p <= prev_t && prev_t == cur_t && prev_p == cur_p {
        assert!(ok);
    }
    if cur_t < prev_t {
        assert!(!ok);
    }
    if prev_p > prev_t || cur_p > cur_t {
        assert!(!ok);
    }
}

#[kani::proof]
fn kani_graph_self_loop_always_rejected() {
    let src: u32 = kani::any();
    let dst: u32 = kani::any();
    assert!(has_self_loop(src, dst) == (src == dst));
}
