//! ONNXRuntime `CUDAExecutionProvider` compatibility matrix across CUDA 11/12/13
//! and `(NVIDIA RTX 4090, AMD RADV, Mesa Lavapipe)` plus overflow-safe tensor
//! allocation validation (`DAB-1360`).

use crate::OnnxConformanceError;

/// Vendor bit for NVIDIA RTX 4090 (`AD102`, `sm_89`).
pub const ORT_VENDOR_NVIDIA: u8 = 1;
/// Vendor bit for AMD RADV.
pub const ORT_VENDOR_RADV: u8 = 2;
/// Vendor bit for Mesa Lavapipe software Vulkan.
pub const ORT_VENDOR_LAVAPIPE: u8 = 4;
/// Maximum permitted single tensor allocation bytes (16 GiB).
pub const ORT_MAX_TENSOR_BYTES: u64 = 17_179_869_184;

/// Supported ONNXRuntime ABI release lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrtAbiVersion {
    /// ONNXRuntime 1.18 ABI.
    V1_18,
    /// ONNXRuntime 1.20 ABI.
    V1_20,
    /// ONNXRuntime 1.22 ABI.
    V1_22,
}

/// Selected ONNXRuntime execution provider path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrtEpKind {
    /// Native CUDA 13.x (`cu130`) execution provider.
    Cuda13Native,
    /// Legacy CUDA 11/12 compatibility execution provider.
    CudaLegacyShim,
    /// AMD RADV Vulkan compute execution provider.
    VulkanRadv,
    /// Mesa Lavapipe deterministic software Vulkan execution provider.
    VulkanLavapipe,
    /// CPU reference fallback (never claimed as GPU accelerated).
    CpuReference,
}

/// Selected execution provider plan and acceleration flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrtEpDecision {
    /// Selected execution provider.
    pub provider: OrtEpKind,
    /// `true` iff backed by hardware GPU acceleration.
    pub is_hardware_accelerated: bool,
    /// `true` when FP16 fast path is permitted.
    pub fp16_enabled: bool,
}

/// Selects an ONNXRuntime execution provider fail-closed.
///
/// Lavapipe never claims hardware acceleration; CUDA 13 never activates without
/// `cu130` symbols; legacy CUDA 11/12 requires `has_legacy_compat`.
pub const fn select_ort_ep(
    abi: OrtAbiVersion,
    cuda_major: u8,
    has_cu130: bool,
    has_legacy_compat: bool,
    vendor_bit: u8,
    requested_fp16: bool,
    allow_cpu_fallback: bool,
) -> Result<OrtEpDecision, OnnxConformanceError> {
    if vendor_bit != ORT_VENDOR_NVIDIA
        && vendor_bit != ORT_VENDOR_RADV
        && vendor_bit != ORT_VENDOR_LAVAPIPE
    {
        return Err(OnnxConformanceError::RatchetViolation {
            reason: "invalid GPU vendor bit for ORT EP selection",
        });
    }
    let fp16_ok = requested_fp16 && !matches!(abi, OrtAbiVersion::V1_18);
    if vendor_bit == ORT_VENDOR_LAVAPIPE {
        return Ok(OrtEpDecision {
            provider: OrtEpKind::VulkanLavapipe,
            is_hardware_accelerated: false,
            fp16_enabled: false,
        });
    }
    if vendor_bit == ORT_VENDOR_RADV {
        return Ok(OrtEpDecision {
            provider: OrtEpKind::VulkanRadv,
            is_hardware_accelerated: true,
            fp16_enabled: fp16_ok,
        });
    }
    match cuda_major {
        13 if has_cu130 => Ok(OrtEpDecision {
            provider: OrtEpKind::Cuda13Native,
            is_hardware_accelerated: true,
            fp16_enabled: fp16_ok,
        }),
        11 | 12 if has_legacy_compat => Ok(OrtEpDecision {
            provider: OrtEpKind::CudaLegacyShim,
            is_hardware_accelerated: true,
            fp16_enabled: fp16_ok,
        }),
        11..=13 if allow_cpu_fallback => Ok(OrtEpDecision {
            provider: OrtEpKind::CpuReference,
            is_hardware_accelerated: false,
            fp16_enabled: false,
        }),
        _ => Err(OnnxConformanceError::RatchetViolation {
            reason: "unsupported CUDA ABI generation or missing runtime symbols",
        }),
    }
}

/// Validates tensor byte size `elem_count * elem_bytes` against overflow,
/// zero/poison values, and arena limits (`CWE-190`).
pub const fn validate_ort_tensor_bytes(
    elem_count: u64,
    elem_bytes: u64,
    arena_limit_bytes: u64,
) -> Result<u64, OnnxConformanceError> {
    if elem_count == 0
        || elem_bytes == 0
        || elem_count == u64::MAX
        || elem_bytes == u64::MAX
        || arena_limit_bytes == 0
        || arena_limit_bytes > ORT_MAX_TENSOR_BYTES
    {
        return Err(OnnxConformanceError::RatchetViolation {
            reason: "invalid tensor dimension or arena limit",
        });
    }
    let Some(total) = elem_count.checked_mul(elem_bytes) else {
        return Err(OnnxConformanceError::RatchetViolation {
            reason: "tensor byte size overflow",
        });
    };
    if total > arena_limit_bytes {
        return Err(OnnxConformanceError::RatchetViolation {
            reason: "tensor exceeds arena byte budget",
        });
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ort_ep_matrix_and_tensor_bounds() {
        let cu13 = select_ort_ep(
            OrtAbiVersion::V1_22,
            13,
            true,
            false,
            ORT_VENDOR_NVIDIA,
            true,
            false,
        )
        .unwrap();
        assert_eq!(cu13.provider, OrtEpKind::Cuda13Native);
        assert!(cu13.is_hardware_accelerated);
        assert!(cu13.fp16_enabled);

        assert!(
            select_ort_ep(
                OrtAbiVersion::V1_22,
                13,
                false,
                true,
                ORT_VENDOR_NVIDIA,
                true,
                false
            )
            .is_err()
        );
        let fb = select_ort_ep(
            OrtAbiVersion::V1_22,
            13,
            false,
            false,
            ORT_VENDOR_NVIDIA,
            true,
            true,
        )
        .unwrap();
        assert_eq!(fb.provider, OrtEpKind::CpuReference);
        assert!(!fb.is_hardware_accelerated);

        let llp = select_ort_ep(
            OrtAbiVersion::V1_20,
            12,
            true,
            true,
            ORT_VENDOR_LAVAPIPE,
            true,
            false,
        )
        .unwrap();
        assert_eq!(llp.provider, OrtEpKind::VulkanLavapipe);
        assert!(!llp.is_hardware_accelerated);

        let radv = select_ort_ep(
            OrtAbiVersion::V1_18,
            12,
            true,
            true,
            ORT_VENDOR_RADV,
            true,
            false,
        )
        .unwrap();
        assert_eq!(radv.provider, OrtEpKind::VulkanRadv);
        assert!(!radv.fp16_enabled);

        assert_eq!(validate_ort_tensor_bytes(1024, 4, 8192), Ok(4096));
        assert!(validate_ort_tensor_bytes(u64::MAX / 2, 4, 8192).is_err());
        assert!(validate_ort_tensor_bytes(4096, 4, 8192).is_err());
    }
}
