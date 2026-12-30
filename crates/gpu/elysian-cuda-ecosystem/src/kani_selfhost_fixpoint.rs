//! Zero-`kani::assume` bounded proofs for `selfhost_fixpoint`.

use crate::cuda13_coopmat::CudaGeneration;
use crate::selfhost_fixpoint::{
    FIXPOINT_REQUIRED_MASK, FixpointVerdict, evaluate_fixpoint_ladder, is_valid_stage_digest,
    validate_cuda_generation_pair,
};

#[kani::proof]
fn kani_fixpoint_verdict_requires_full_stack_and_equal_digests() {
    let mask: u8 = kani::any();
    let b1: u8 = kani::any();
    let b2: u8 = kani::any();
    let b3: u8 = kani::any();
    let d1 = [b1; 32];
    let d2 = [b2; 32];
    let d3 = [b3; 32];
    if evaluate_fixpoint_ladder(mask, &d1, &d2, &d3) == FixpointVerdict::ReproducibleFixpoint {
        assert_eq!(mask, FIXPOINT_REQUIRED_MASK);
        assert!(is_valid_stage_digest(&d1));
        assert!(is_valid_stage_digest(&d2));
        assert!(is_valid_stage_digest(&d3));
        assert_eq!(b2, b3);
    }
}

#[kani::proof]
fn kani_cuda_gen_pair_never_downgrades() {
    let drv_tag: u8 = kani::any();
    let driver_gen = match drv_tag % 3 {
        0 => CudaGeneration::Cuda11Legacy,
        1 => CudaGeneration::Cuda12,
        _ => CudaGeneration::Cuda13,
    };
    let ptx: u16 = kani::any();
    let max_sm: u16 = kani::any();
    let req_sm: u16 = kani::any();
    let req_ptx: u16 = kani::any();
    let flags: u8 = kani::any();
    if validate_cuda_generation_pair(
        CudaGeneration::Cuda13,
        driver_gen,
        ptx,
        max_sm,
        req_sm,
        req_ptx,
        flags,
    )
    .is_ok()
    {
        assert_eq!(driver_gen, CudaGeneration::Cuda13);
        assert_ne!(flags & 1, 0);
        assert!(req_sm > 0 && req_sm <= max_sm);
        assert!(ptx >= 87 && req_ptx <= ptx);
    }
}
