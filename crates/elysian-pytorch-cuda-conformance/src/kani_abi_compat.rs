//! Zero-`kani::assume` bounded proofs for `abi_compat`.

use crate::abi_compat::{
    TORCH_VENDOR_LAVAPIPE, TorchCudaBuild, TorchDtype, build_kernel_cache_key,
    validate_torch_cuda_dispatch,
};

#[kani::proof]
fn kani_torch_dispatch_never_downgrades() {
    let btag: u8 = kani::any();
    let build = match btag & 3 {
        0 => TorchCudaBuild::Cu118Legacy,
        1 => TorchCudaBuild::Cu124,
        2 => TorchCudaBuild::Cu128,
        _ => TorchCudaBuild::Cu130,
    };
    let drv: u8 = kani::any();
    let sm: u16 = kani::any();
    let has_cu130: bool = kani::any();
    let has_legacy: bool = kani::any();
    let vendor: u8 = kani::any();

    if validate_torch_cuda_dispatch(build, drv, sm, has_cu130, has_legacy, vendor).is_ok() {
        assert!(drv >= build.min_driver_major());
        assert!(drv != u8::MAX);
        assert!(sm > 0 && sm != u16::MAX);
        if build == TorchCudaBuild::Cu130 {
            assert!(has_cu130);
        } else {
            assert!(has_legacy);
        }
    }
}

#[kani::proof]
fn kani_torch_cache_key_injective_and_lavapipe_no_hw_coopmat() {
    let sm: u16 = kani::any();
    let vendor: u8 = kani::any();
    let dtag: u8 = kani::any();
    let dtype = match dtag & 3 {
        0 => TorchDtype::Fp32,
        1 => TorchDtype::Fp16,
        2 => TorchDtype::Bf16,
        _ => TorchDtype::Int8,
    };
    let cm: bool = kani::any();
    if let Ok(k1) = build_kernel_cache_key(TorchCudaBuild::Cu130, sm, vendor, dtype, cm) {
        let k2 = build_kernel_cache_key(TorchCudaBuild::Cu124, sm, vendor, dtype, cm).unwrap();
        assert_ne!(k1, k2);
        if vendor == TORCH_VENDOR_LAVAPIPE {
            assert_eq!(k1 & 1, 0);
        }
    }
}
