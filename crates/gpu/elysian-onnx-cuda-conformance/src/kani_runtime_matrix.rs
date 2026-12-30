//! Zero-`kani::assume` bounded proofs for `runtime_matrix`.

use crate::runtime_matrix::{
    ORT_MAX_TENSOR_BYTES, ORT_VENDOR_LAVAPIPE, OrtAbiVersion, OrtEpKind, select_ort_ep,
    validate_ort_tensor_bytes,
};

#[kani::proof]
fn kani_ort_lavapipe_never_claims_hw_and_cu13_requires_symbols() {
    let abi_tag: u8 = kani::any();
    let abi = match abi_tag % 3 {
        0 => OrtAbiVersion::V1_18,
        1 => OrtAbiVersion::V1_20,
        _ => OrtAbiVersion::V1_22,
    };
    let cuda_major: u8 = kani::any();
    let has_cu130: bool = kani::any();
    let has_legacy: bool = kani::any();
    let vendor_bit: u8 = kani::any();
    let req_fp16: bool = kani::any();
    let allow_cpu: bool = kani::any();

    if let Ok(dec) = select_ort_ep(
        abi, cuda_major, has_cu130, has_legacy, vendor_bit, req_fp16, allow_cpu,
    ) {
        if vendor_bit == ORT_VENDOR_LAVAPIPE {
            assert_eq!(dec.provider, OrtEpKind::VulkanLavapipe);
            assert!(!dec.is_hardware_accelerated);
        }
        if dec.provider == OrtEpKind::Cuda13Native {
            assert_eq!(cuda_major, 13);
            assert!(has_cu130);
        }
        if dec.provider == OrtEpKind::CpuReference {
            assert!(!dec.is_hardware_accelerated);
            assert!(allow_cpu);
        }
    }
}

#[kani::proof]
fn kani_ort_tensor_bytes_overflow_free() {
    let count: u64 = kani::any();
    let elem_bytes: u64 = kani::any();
    let limit: u64 = kani::any();
    if let Ok(total) = validate_ort_tensor_bytes(count, elem_bytes, limit) {
        assert!(count > 0 && elem_bytes > 0);
        assert!(limit > 0 && limit <= ORT_MAX_TENSOR_BYTES);
        assert_eq!(count.checked_mul(elem_bytes), Some(total));
        assert!(total <= limit);
    }
}
