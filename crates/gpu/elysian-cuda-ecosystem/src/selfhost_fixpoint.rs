//! Reproducible self-hosting fixpoint ladder for the 5-component Elysian Realm
//! OS stack (`PhiLia093` + `Elysia` + `elysia-zfs` + `ElyMalloc` + `ElyLD`)
//! and cross-generation CUDA 11/12/13 driver-runtime compatibility checks
//! (`DAB-1360`).

use crate::EcosystemError;
use crate::cuda13_coopmat::{CudaAbiProfile, CudaGeneration, validate_cuda_abi_compat};

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};

/// Component bit: `PhiLia093` default UEFI bootloader.
pub const COMP_BIT_PHILIA: u8 = 1 << 0;
/// Component bit: `Elysia` kernel.
pub const COMP_BIT_ELYSIA: u8 = 1 << 1;
/// Component bit: `elysia-zfs` storage stack.
pub const COMP_BIT_ZFS: u8 = 1 << 2;
/// Component bit: `ElyMalloc` hardened allocator.
pub const COMP_BIT_ELYMALLOC: u8 = 1 << 3;
/// Component bit: `ElyLD` custom linker.
pub const COMP_BIT_ELYLD: u8 = 1 << 4;
/// Required bitmask covering all 5 self-hosting stack components (`0b11111`).
pub const FIXPOINT_REQUIRED_MASK: u8 = 31;

/// Reproducible bootstrap stage identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum FixpointStage {
    /// Stage 0: host toolchain bootstrap.
    Stage0HostBootstrap = 0,
    /// Stage 1: target build using Stage 0 outputs.
    Stage1TargetBuild = 1,
    /// Stage 2: self-rebuild inside Elysia using Stage 1 outputs.
    Stage2SelfRebuild = 2,
    /// Stage 3: reproducibility fixpoint verified (`stage2 == stage3`).
    Stage3FixpointVerified = 3,
}

/// Terminal verdict of evaluating the self-hosting fixpoint ladder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixpointVerdict {
    /// All 5 components present and `stage2_digest == stage3_digest`.
    ReproducibleFixpoint,
    /// All 5 components present, valid digests, but `stage2 != stage3`.
    NonReproducibleDrift,
    /// Missing component, unknown component bit, or poison/zero digest.
    InvalidOrIncomplete,
}

/// Checks that a 32-byte artifact digest is neither all-zero nor all-`0xFF` poison.
#[must_use]
pub const fn is_valid_stage_digest(digest: &[u8; 32]) -> bool {
    let mut all_zero = true;
    let mut all_ones = true;
    let mut i = 0usize;
    while i < 32 {
        if digest[i] != 0 {
            all_zero = false;
        }
        if digest[i] != 0xFF {
            all_ones = false;
        }
        i += 1;
    }
    !all_zero && !all_ones
}

/// Constant-time 32-byte digest equality helper.
#[must_use]
pub const fn digests_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Evaluates the 5-component self-hosting fixpoint ladder fail-closed.
#[must_use]
pub const fn evaluate_fixpoint_ladder(
    present_mask: u8,
    stage1_digest: &[u8; 32],
    stage2_digest: &[u8; 32],
    stage3_digest: &[u8; 32],
) -> FixpointVerdict {
    if present_mask != FIXPOINT_REQUIRED_MASK {
        return FixpointVerdict::InvalidOrIncomplete;
    }
    if !is_valid_stage_digest(stage1_digest)
        || !is_valid_stage_digest(stage2_digest)
        || !is_valid_stage_digest(stage3_digest)
    {
        return FixpointVerdict::InvalidOrIncomplete;
    }
    if digests_equal(stage2_digest, stage3_digest) {
        FixpointVerdict::ReproducibleFixpoint
    } else {
        FixpointVerdict::NonReproducibleDrift
    }
}

/// Validates a CUDA runtime generation against a host driver generation.
///
/// A newer host driver (`driver_gen >= runtime_gen`) may run legacy CUDA 11/12
/// workloads when `has_legacy_compat` is enabled, or CUDA 13 workloads when
/// `has_cu130_symbols` is enabled. Downgrades (`driver_gen < runtime_gen`) are
/// always rejected.
pub const fn validate_cuda_generation_pair(
    runtime_gen: CudaGeneration,
    driver_gen: CudaGeneration,
    ptx_isa_x10: u16,
    max_sm_arch: u16,
    requested_sm: u16,
    required_ptx_x10: u16,
    flags: u8,
) -> Result<(), EcosystemError> {
    let rt_rank = match runtime_gen {
        CudaGeneration::Cuda11Legacy => 11u8,
        CudaGeneration::Cuda12 => 12u8,
        CudaGeneration::Cuda13 => 13u8,
    };
    let drv_rank = match driver_gen {
        CudaGeneration::Cuda11Legacy => 11u8,
        CudaGeneration::Cuda12 => 12u8,
        CudaGeneration::Cuda13 => 13u8,
    };
    if drv_rank < rt_rank {
        return Err(EcosystemError::InvalidManifest {
            reason: "driver CUDA generation older than runtime requirement",
        });
    }
    let has_cu130_symbols = (flags & 1) != 0;
    let has_legacy_compat = (flags & 2) != 0;
    let profile = CudaAbiProfile {
        generation: runtime_gen,
        ptx_isa_x10,
        max_sm_arch,
        has_cu130_symbols,
        has_legacy_compat,
    };
    validate_cuda_abi_compat(profile, requested_sm, required_ptx_x10)
}

/// Lock-free monotonic stage progress latch for the self-hosting ladder.
///
/// Stage progression is strictly monotonic (`0 -> 1 -> 2 -> 3`) and never
/// regresses once advanced.
pub struct AtomicFixpointLatch {
    stage: AtomicU8,
}

impl Default for AtomicFixpointLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicFixpointLatch {
    /// Creates a latch at [`FixpointStage::Stage0HostBootstrap`].
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stage: AtomicU8::new(FixpointStage::Stage0HostBootstrap as u8),
        }
    }

    /// Creates a latch at [`FixpointStage::Stage0HostBootstrap`].
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            stage: AtomicU8::new(FixpointStage::Stage0HostBootstrap as u8),
        }
    }

    /// Returns the current stage value (`Acquire`).
    #[must_use]
    pub fn current_stage(&self) -> u8 {
        self.stage.load(Ordering::Acquire)
    }

    /// Advances the latch to `target` iff `target > current` and `target <= 3`.
    /// Returns the resulting stage value.
    pub fn advance_to(&self, target: FixpointStage) -> u8 {
        let next = target as u8;
        let mut cur = self.stage.load(Ordering::Acquire);
        loop {
            if next <= cur {
                return cur;
            }
            match self
                .stage
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next,
                Err(obs) => cur = obs,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cuda13_coopmat::SM_ADA_RTX4090;

    #[test]
    fn fixpoint_ladder_and_cuda_gen_pair() {
        let d1 = [0x11u8; 32];
        let d2 = [0x22u8; 32];
        let d3 = [0x22u8; 32];
        let d_bad = [0x33u8; 32];
        let zero = [0u8; 32];
        let poison = [0xFFu8; 32];

        assert_eq!(
            evaluate_fixpoint_ladder(FIXPOINT_REQUIRED_MASK, &d1, &d2, &d3),
            FixpointVerdict::ReproducibleFixpoint
        );
        assert_eq!(
            evaluate_fixpoint_ladder(FIXPOINT_REQUIRED_MASK, &d1, &d2, &d_bad),
            FixpointVerdict::NonReproducibleDrift
        );
        assert_eq!(
            evaluate_fixpoint_ladder(FIXPOINT_REQUIRED_MASK & !COMP_BIT_PHILIA, &d1, &d2, &d3),
            FixpointVerdict::InvalidOrIncomplete
        );
        assert_eq!(
            evaluate_fixpoint_ladder(FIXPOINT_REQUIRED_MASK, &zero, &d2, &d3),
            FixpointVerdict::InvalidOrIncomplete
        );
        assert_eq!(
            evaluate_fixpoint_ladder(FIXPOINT_REQUIRED_MASK, &d1, &poison, &poison),
            FixpointVerdict::InvalidOrIncomplete
        );

        assert!(
            validate_cuda_generation_pair(
                CudaGeneration::Cuda11Legacy,
                CudaGeneration::Cuda13,
                87,
                100,
                SM_ADA_RTX4090,
                70,
                0b11,
            )
            .is_ok()
        );
        assert!(
            validate_cuda_generation_pair(
                CudaGeneration::Cuda13,
                CudaGeneration::Cuda12,
                87,
                100,
                SM_ADA_RTX4090,
                87,
                0b11,
            )
            .is_err()
        );

        let latch = AtomicFixpointLatch::new();
        assert_eq!(latch.advance_to(FixpointStage::Stage2SelfRebuild), 2);
        assert_eq!(latch.advance_to(FixpointStage::Stage1TargetBuild), 2);
        assert_eq!(latch.advance_to(FixpointStage::Stage3FixpointVerified), 3);
    }
}
