// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic 3-tier artifact router (`NativeLibFastPath -> FatbinPtx ->
//! StrippedSass`) and lock-free absorbing cache latch (`DAB-1603`).

use crate::error::CubinError;
use crate::sync_prim::{AtomicU64, Ordering};

/// High-bit absorbing fault flag in [`AtomicCubinCacheLatch`].
pub const CACHE_LATCH_FAULT_BIT: u64 = 0x8000_0000_0000_0000;

/// Per-tier 21-bit counter mask in [`AtomicCubinCacheLatch`].
pub const CACHE_TIER_COUNTER_MASK: u64 = 0x001F_FFFF;

/// Bit shift for `ptx_hits` inside the packed latch word.
pub const CACHE_PTX_SHIFT: u32 = 21;

/// Bit shift for `native_hits` inside the packed latch word.
pub const CACHE_NATIVE_SHIFT: u32 = 42;

/// Ordered kernel artifact routing tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RouteTier {
    /// Highest-priority fast path using a native Rust/Vulkan library implementation.
    NativeLibFastPath,
    /// Portable PTX payload extracted from the fatbin container.
    FatbinPtx,
    /// Stripped ELF64 CUBIN SASS fallback (requires explicit opt-in).
    StrippedSass,
}

/// Capabilities describing available artifacts for one kernel launch request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingRequest {
    /// True if a native library fast-path kernel matches this symbol.
    pub has_native_lib_symbol: bool,
    /// True if the fatbin contains a compatible PTX payload.
    pub has_compatible_ptx: bool,
    /// True if the fatbin contains a compatible ELF64 CUBIN payload.
    pub has_compatible_cubin: bool,
    /// True if stripped SASS fallback is permitted by policy.
    pub allow_sass_fallback: bool,
}

/// Deterministically select the highest-priority valid artifact tier.
pub const fn route_kernel_artifact(req: RoutingRequest) -> Result<RouteTier, CubinError> {
    if req.has_native_lib_symbol {
        Ok(RouteTier::NativeLibFastPath)
    } else if req.has_compatible_ptx {
        Ok(RouteTier::FatbinPtx)
    } else if req.has_compatible_cubin && req.allow_sass_fallback {
        Ok(RouteTier::StrippedSass)
    } else {
        Err(CubinError::NoCompatibleArtifact)
    }
}

/// Pack `(faulted, native_hits, ptx_hits, sass_hits)` into one 64-bit word.
#[inline]
#[must_use]
pub const fn pack_cache_latch(
    faulted: bool,
    native_hits: u32,
    ptx_hits: u32,
    sass_hits: u32,
) -> u64 {
    let mut w = ((native_hits as u64 & CACHE_TIER_COUNTER_MASK) << CACHE_NATIVE_SHIFT)
        | ((ptx_hits as u64 & CACHE_TIER_COUNTER_MASK) << CACHE_PTX_SHIFT)
        | (sass_hits as u64 & CACHE_TIER_COUNTER_MASK);
    if faulted {
        w |= CACHE_LATCH_FAULT_BIT;
    }
    w
}

/// Unpack a 64-bit cache latch word into `(faulted, native_hits, ptx_hits, sass_hits)`.
#[inline]
#[must_use]
pub const fn unpack_cache_latch(word: u64) -> (bool, u32, u32, u32) {
    (
        (word & CACHE_LATCH_FAULT_BIT) != 0,
        ((word >> CACHE_NATIVE_SHIFT) & CACHE_TIER_COUNTER_MASK) as u32,
        ((word >> CACHE_PTX_SHIFT) & CACHE_TIER_COUNTER_MASK) as u32,
        (word & CACHE_TIER_COUNTER_MASK) as u32,
    )
}

/// Snapshot of an [`AtomicCubinCacheLatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheLatchSnapshot {
    /// Absorbing fault state.
    pub faulted: bool,
    /// Number of routed `NativeLibFastPath` hits.
    pub native_hits: u32,
    /// Number of routed `FatbinPtx` hits.
    pub ptx_hits: u32,
    /// Number of routed `StrippedSass` hits.
    pub sass_hits: u32,
}

/// Single-word lock-free latch tracking per-tier routing hits and absorbing faults.
#[derive(Debug)]
pub struct AtomicCubinCacheLatch {
    word: AtomicU64,
}

impl AtomicCubinCacheLatch {
    /// Construct a fresh latch with zero hits and `faulted = false`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Construct a fresh latch (Loom build).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Read a consistent snapshot of the latch.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> CacheLatchSnapshot {
        let (faulted, native_hits, ptx_hits, sass_hits) =
            unpack_cache_latch(self.word.load(Ordering::Acquire));
        CacheLatchSnapshot {
            faulted,
            native_hits,
            ptx_hits,
            sass_hits,
        }
    }

    /// Increment the counter for `tier`, refusing if faulted or saturated.
    pub fn record_route(&self, tier: RouteTier) -> Result<(), CubinError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, mut n, mut p, mut s) = unpack_cache_latch(cur);
            if faulted {
                return Err(CubinError::CacheFaulted);
            }
            let max_c = CACHE_TIER_COUNTER_MASK as u32;
            match tier {
                RouteTier::NativeLibFastPath => {
                    if n >= max_c {
                        return Err(CubinError::CacheFaulted);
                    }
                    n += 1;
                }
                RouteTier::FatbinPtx => {
                    if p >= max_c {
                        return Err(CubinError::CacheFaulted);
                    }
                    p += 1;
                }
                RouteTier::StrippedSass => {
                    if s >= max_c {
                        return Err(CubinError::CacheFaulted);
                    }
                    s += 1;
                }
            }
            let next = pack_cache_latch(false, n, p, s);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Trip the absorbing fault bit while preserving recorded counters.
    pub fn trip_fault(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (_, n, p, s) = unpack_cache_latch(cur);
            let next = pack_cache_latch(true, n, p, s);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}

impl Default for AtomicCubinCacheLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_precedence_and_latch() {
        assert_eq!(
            route_kernel_artifact(RoutingRequest {
                has_native_lib_symbol: true,
                has_compatible_ptx: true,
                has_compatible_cubin: true,
                allow_sass_fallback: true,
            }),
            Ok(RouteTier::NativeLibFastPath)
        );
        assert_eq!(
            route_kernel_artifact(RoutingRequest {
                has_native_lib_symbol: false,
                has_compatible_ptx: true,
                has_compatible_cubin: true,
                allow_sass_fallback: true,
            }),
            Ok(RouteTier::FatbinPtx)
        );
        assert_eq!(
            route_kernel_artifact(RoutingRequest {
                has_native_lib_symbol: false,
                has_compatible_ptx: false,
                has_compatible_cubin: true,
                allow_sass_fallback: true,
            }),
            Ok(RouteTier::StrippedSass)
        );
        assert_eq!(
            route_kernel_artifact(RoutingRequest {
                has_native_lib_symbol: false,
                has_compatible_ptx: false,
                has_compatible_cubin: true,
                allow_sass_fallback: false,
            }),
            Err(CubinError::NoCompatibleArtifact)
        );

        let latch = AtomicCubinCacheLatch::new();
        latch.record_route(RouteTier::NativeLibFastPath).unwrap();
        latch.record_route(RouteTier::FatbinPtx).unwrap();
        latch.record_route(RouteTier::StrippedSass).unwrap();
        latch.trip_fault();
        assert_eq!(
            latch.record_route(RouteTier::FatbinPtx),
            Err(CubinError::CacheFaulted)
        );
        assert_eq!(
            latch.snapshot(),
            CacheLatchSnapshot {
                faulted: true,
                native_hits: 1,
                ptx_hits: 1,
                sass_hits: 1,
            }
        );
    }
}
