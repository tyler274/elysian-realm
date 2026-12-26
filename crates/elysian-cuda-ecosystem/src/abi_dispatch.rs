//! Clean-room (`MIT OR Apache-2.0`) C-ABI-compatible CUDA-over-Vulkan dispatcher
//! covering CUDA 13.x (`cu130`) + legacy un-recompiled CUDA 11/12 ABI routing,
//! `DAB-1213` GPU fault/OOM/poison containment, and lock-free health gating
//! (`DAB-1456`).

use crate::cuda13_coopmat::CudaGeneration;

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};

/// PCIe/MMIO 32-bit all-ones poison sentinel (`DAB-1213`).
pub const GPU_MMIO_POISON_U32: u32 = 0xFFFF_FFFF;
/// PCIe/MMIO 64-bit all-ones poison sentinel (`DAB-1213`).
pub const GPU_MMIO_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Cyrene RTX 4090 reported VRAM ceiling in bytes (`24564 MiB`).
pub const GPU_MAX_VRAM_BYTES: u64 = 25_757_220_864;
/// Hard ceiling on bounded GPU fence polling iterations.
pub const GPU_MAX_TIMEOUT_ITERS: u32 = 1024;
/// Maximum permitted single-dimension launch grid or block size.
pub const GPU_MAX_LAUNCH_DIM: u32 = 65_535;
/// Maximum permitted total threads per launch (`grid * block`).
pub const GPU_MAX_LAUNCH_THREADS: u64 = 4_294_967_296;
/// Bit 0: health gate is initialized and ready for launches.
pub const GPU_HEALTH_READY_BIT: u8 = 1;
/// Bit 1: absorbing GPU fault latch (poison/OOM/device-lost); blocks launches.
pub const GPU_HEALTH_FAULT_BIT: u8 = 2;

/// External conformance fixture suite identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConformanceSuiteId {
    /// Upstream NVIDIA CUDA Samples fixtures.
    CudaSamples,
    /// ONNX Runtime `CUDAExecutionProvider` fixtures.
    OnnxRuntimeEp,
    /// PyTorch CUDA parity fixtures.
    PyTorchParity,
    /// Local Voicebox / LLM inference fixtures.
    VoiceboxLlm,
}

/// Fail-closed GPU fault or ABI violation category (`DAB-1213`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuFaultKind {
    /// MMIO/BAR all-ones poison read observed.
    MmioPoison,
    /// Requested VRAM exceeded limit or overflowed accounting.
    OutOfMemory,
    /// Device lost or health gate latched in fault state.
    DeviceLost,
    /// Launch dimensions zero, poisoned, or overflowed limits.
    LaunchOverflow,
    /// Requested CUDA ABI generation or symbol set is unsupported.
    AbiUnsupported,
    /// Fence polling budget exhausted without reaching target sequence.
    FenceTimeout,
}

/// Routed CUDA-over-Vulkan ABI dispatch target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiRouteKind {
    /// Native CUDA 13.x (`cu130`) C-ABI dispatch.
    NativeCu130,
    /// Legacy un-recompiled CUDA 11/12 compatibility shim dispatch.
    LegacyCompatShim,
}

/// Validated C-ABI kernel launch dispatch request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CudaAbiRequest {
    /// Requested CUDA toolkit ABI generation.
    pub runtime_gen: CudaGeneration,
    /// Host driver CUDA generation.
    pub driver_gen: CudaGeneration,
    /// ABI function opcode.
    pub opcode: u32,
    /// Grid dimension (`x`).
    pub grid_x: u32,
    /// Block dimension (`x`).
    pub block_x: u32,
    /// Whether `cu130` symbol table is loaded.
    pub has_cu130: bool,
    /// Whether legacy CUDA 11/12 shim table is loaded.
    pub has_legacy_compat: bool,
}

/// Validates and routes a C-ABI CUDA-over-Vulkan launch request fail-closed.
pub const fn dispatch_cuda_abi(req: CudaAbiRequest) -> Result<AbiRouteKind, GpuFaultKind> {
    if req.opcode == GPU_MMIO_POISON_U32
        || req.grid_x == GPU_MMIO_POISON_U32
        || req.block_x == GPU_MMIO_POISON_U32
    {
        return Err(GpuFaultKind::MmioPoison);
    }
    if req.grid_x == 0
        || req.block_x == 0
        || req.grid_x > GPU_MAX_LAUNCH_DIM
        || req.block_x > GPU_MAX_LAUNCH_DIM
    {
        return Err(GpuFaultKind::LaunchOverflow);
    }
    let Some(total_threads) = (req.grid_x as u64).checked_mul(req.block_x as u64) else {
        return Err(GpuFaultKind::LaunchOverflow);
    };
    if total_threads == 0 || total_threads > GPU_MAX_LAUNCH_THREADS {
        return Err(GpuFaultKind::LaunchOverflow);
    }
    let rt_rank = match req.runtime_gen {
        CudaGeneration::Cuda11Legacy => 11u8,
        CudaGeneration::Cuda12 => 12u8,
        CudaGeneration::Cuda13 => 13u8,
    };
    let drv_rank = match req.driver_gen {
        CudaGeneration::Cuda11Legacy => 11u8,
        CudaGeneration::Cuda12 => 12u8,
        CudaGeneration::Cuda13 => 13u8,
    };
    if drv_rank < rt_rank {
        return Err(GpuFaultKind::AbiUnsupported);
    }
    match req.runtime_gen {
        CudaGeneration::Cuda13 => {
            if req.has_cu130 {
                Ok(AbiRouteKind::NativeCu130)
            } else {
                Err(GpuFaultKind::AbiUnsupported)
            }
        }
        CudaGeneration::Cuda11Legacy | CudaGeneration::Cuda12 => {
            if req.has_legacy_compat {
                Ok(AbiRouteKind::LegacyCompatShim)
            } else {
                Err(GpuFaultKind::AbiUnsupported)
            }
        }
    }
}

/// Overflow-free VRAM allocation guard enforcing explicit OOM limits (`DAB-1213`).
pub const fn validate_vram_alloc(
    requested_bytes: u64,
    used_bytes: u64,
    limit_bytes: u64,
) -> Result<u64, GpuFaultKind> {
    if requested_bytes == GPU_MMIO_POISON_U64
        || used_bytes == GPU_MMIO_POISON_U64
        || limit_bytes == GPU_MMIO_POISON_U64
    {
        return Err(GpuFaultKind::MmioPoison);
    }
    if requested_bytes == 0 || limit_bytes == 0 || limit_bytes > GPU_MAX_VRAM_BYTES {
        return Err(GpuFaultKind::OutOfMemory);
    }
    let Some(next_used) = used_bytes.checked_add(requested_bytes) else {
        return Err(GpuFaultKind::OutOfMemory);
    };
    if next_used > limit_bytes {
        return Err(GpuFaultKind::OutOfMemory);
    }
    Ok(next_used)
}

/// Terminal outcome of [`poll_gpu_fence_bounded`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuFenceOutcome {
    /// Fence signaled with observed sequence `>= target_seq`.
    Signaled(u32),
    /// MMIO all-ones poison read observed.
    Poisoned,
    /// Polling iteration cap exhausted.
    TimedOut,
}

/// Polls a GPU fence with a hard iteration ceiling, aborting immediately on poison.
pub fn poll_gpu_fence_bounded<F>(
    mut read_fence: F,
    target_seq: u32,
    max_iters: u32,
) -> GpuFenceOutcome
where
    F: FnMut() -> u32,
{
    let cap = if max_iters > GPU_MAX_TIMEOUT_ITERS {
        GPU_MAX_TIMEOUT_ITERS
    } else {
        max_iters
    };
    let mut i = 0u32;
    while i < cap {
        let val = read_fence();
        if val == GPU_MMIO_POISON_U32 {
            return GpuFenceOutcome::Poisoned;
        }
        if val >= target_seq {
            return GpuFenceOutcome::Signaled(val);
        }
        i += 1;
    }
    GpuFenceOutcome::TimedOut
}

/// Lock-free GPU health gate with an absorbing fault latch (`DAB-1213`).
///
/// Once [`Self::latch_fault`] sets [`GPU_HEALTH_FAULT_BIT`], [`Self::try_admit_launch`]
/// permanently fails closed with [`GpuFaultKind::DeviceLost`].
pub struct AtomicGpuHealthGate {
    state: AtomicU8,
}

impl Default for AtomicGpuHealthGate {
    fn default() -> Self {
        Self::new_ready()
    }
}

impl AtomicGpuHealthGate {
    /// Creates an initialized, fault-free health gate.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new_ready() -> Self {
        Self {
            state: AtomicU8::new(GPU_HEALTH_READY_BIT),
        }
    }

    /// Creates an initialized, fault-free health gate.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new_ready() -> Self {
        Self {
            state: AtomicU8::new(GPU_HEALTH_READY_BIT),
        }
    }

    /// Reads the raw state word (`Acquire`).
    #[must_use]
    pub fn raw_state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    /// Irreversibly latches a GPU fault (`AcqRel`), blocking all future launches.
    pub fn latch_fault(&self) {
        self.state.fetch_or(GPU_HEALTH_FAULT_BIT, Ordering::AcqRel);
    }

    /// Admits a launch iff ready and not fault-latched.
    pub fn try_admit_launch(&self) -> Result<(), GpuFaultKind> {
        let s = self.state.load(Ordering::Acquire);
        if (s & GPU_HEALTH_FAULT_BIT) != 0 || (s & GPU_HEALTH_READY_BIT) == 0 {
            Err(GpuFaultKind::DeviceLost)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_dispatch_vram_fence_and_health_gate() {
        let cu13 = CudaAbiRequest {
            runtime_gen: CudaGeneration::Cuda13,
            driver_gen: CudaGeneration::Cuda13,
            opcode: 1,
            grid_x: 128,
            block_x: 256,
            has_cu130: true,
            has_legacy_compat: true,
        };
        assert_eq!(dispatch_cuda_abi(cu13), Ok(AbiRouteKind::NativeCu130));

        let legacy = CudaAbiRequest {
            runtime_gen: CudaGeneration::Cuda11Legacy,
            ..cu13
        };
        assert_eq!(
            dispatch_cuda_abi(legacy),
            Ok(AbiRouteKind::LegacyCompatShim)
        );

        let poison = CudaAbiRequest {
            opcode: GPU_MMIO_POISON_U32,
            ..cu13
        };
        assert_eq!(dispatch_cuda_abi(poison), Err(GpuFaultKind::MmioPoison));

        let downgrade = CudaAbiRequest {
            driver_gen: CudaGeneration::Cuda12,
            ..cu13
        };
        assert_eq!(
            dispatch_cuda_abi(downgrade),
            Err(GpuFaultKind::AbiUnsupported)
        );

        assert_eq!(validate_vram_alloc(4096, 4096, 16384), Ok(8192));
        assert_eq!(
            validate_vram_alloc(GPU_MMIO_POISON_U64, 0, 16384),
            Err(GpuFaultKind::MmioPoison)
        );
        assert_eq!(
            validate_vram_alloc(12_000, 8_000, 16_384),
            Err(GpuFaultKind::OutOfMemory)
        );

        assert_eq!(
            poll_gpu_fence_bounded(|| GPU_MMIO_POISON_U32, 4, 8),
            GpuFenceOutcome::Poisoned
        );
        let mut calls = 0u32;
        assert_eq!(
            poll_gpu_fence_bounded(
                || {
                    calls += 1;
                    0
                },
                4,
                GPU_MAX_TIMEOUT_ITERS + 50,
            ),
            GpuFenceOutcome::TimedOut
        );
        assert_eq!(calls, GPU_MAX_TIMEOUT_ITERS);

        let gate = AtomicGpuHealthGate::new_ready();
        assert_eq!(gate.try_admit_launch(), Ok(()));
        gate.latch_fault();
        assert_eq!(gate.try_admit_launch(), Err(GpuFaultKind::DeviceLost));
        assert_ne!(gate.raw_state() & GPU_HEALTH_FAULT_BIT, 0);
    }
}
