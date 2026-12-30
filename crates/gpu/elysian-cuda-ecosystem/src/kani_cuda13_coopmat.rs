//! Zero-`kani::assume` bounded proofs for `cuda13_coopmat`.

use crate::cuda13_coopmat::{
    CoopMatPath, CoopMatPrecision, CoopMatShape, CudaAbiProfile, CudaGeneration, GpuVendorIcd,
    select_coopmat_plan, validate_cuda_abi_compat,
};

#[kani::proof]
fn kani_cuda13_and_legacy_abi_guards() {
    let cuda_gen = match kani::any::<u8>() % 3 {
        0 => CudaGeneration::Cuda11Legacy,
        1 => CudaGeneration::Cuda12,
        _ => CudaGeneration::Cuda13,
    };
    let profile = CudaAbiProfile {
        generation: cuda_gen,
        ptx_isa_x10: kani::any(),
        max_sm_arch: kani::any(),
        has_cu130_symbols: kani::any(),
        has_legacy_compat: kani::any(),
    };
    let req_sm: u16 = kani::any();
    let req_ptx: u16 = kani::any();
    if validate_cuda_abi_compat(profile, req_sm, req_ptx).is_ok() {
        assert!(req_sm > 0 && req_sm <= profile.max_sm_arch);
        assert!(profile.ptx_isa_x10 >= cuda_gen.min_ptx_isa());
        assert!(req_ptx <= profile.ptx_isa_x10);
        if matches!(cuda_gen, CudaGeneration::Cuda13) {
            assert!(profile.has_cu130_symbols);
        } else {
            assert!(profile.has_legacy_compat);
        }
    }
}

#[kani::proof]
fn kani_coopmat_lavapipe_never_hw() {
    let prec = match kani::any::<u8>() % 4 {
        0 => CoopMatPrecision::Fp16Fp32Accum,
        1 => CoopMatPrecision::Bf16Fp32Accum,
        2 => CoopMatPrecision::Int8Int32Accum,
        _ => CoopMatPrecision::Fp32Software,
    };
    let shape = CoopMatShape {
        m: kani::any(),
        n: kani::any(),
        k: kani::any(),
    };
    let ext: bool = kani::any();
    let plan = select_coopmat_plan(GpuVendorIcd::MesaLavapipe, prec, shape, ext);
    assert!(plan.path != CoopMatPath::HardwareCoopMat);
    let plan_off = select_coopmat_plan(GpuVendorIcd::NvidiaRtx4090, prec, shape, false);
    assert!(plan_off.path != CoopMatPath::HardwareCoopMat);
}
