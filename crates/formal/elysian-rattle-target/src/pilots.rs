//! Verified pure-safe pilot models for `ElyMalloc` slab/quarantine core and
//! AVX-512/NEON/SVE/RVV memory-scrubber kernels referencing
//! `elysian-x86-model-oracle`, `elysian-aarch64-model`, and
//! `elysian-riscv64-model`.

use elysian_aarch64_model::{
    AAPCS64_SP_ALIGN, AccessKind, BarrierOp, SVE_MAX_VL_BYTES, SVE_MIN_VL_BYTES, SimdContract,
    barrier_orders, check_mte_access,
};
use elysian_riscv64_model::{Lmul, Sew, compute_vlmax, validate_vlen_elen};
use elysian_x86_model_oracle::{DmaDirection, MAX_DMA_LEN_BYTES, MAX_PHYS_ADDR};

use crate::RattleTargetError;
use crate::target::TargetArch;

/// Minimum `ElyMalloc` slab size class in bytes.
pub const MIN_SLAB_CLASS_BYTES: u32 = 16;
/// Maximum `ElyMalloc` slab size class in bytes.
pub const MAX_SLAB_CLASS_BYTES: u32 = 2048;
/// Maximum slots modeled in one deterministic slab instance.
pub const MAX_SLAB_SLOTS: usize = 256;
/// Maximum FIFO quarantine depth modeled in one slab instance.
pub const MAX_QUARANTINE_DEPTH: usize = 64;
/// Maximum single memory-scrub span in bytes (matches `MAX_DMA_LEN_BYTES`, 16 MiB).
pub const MAX_SCRUB_BYTES: u64 = 16_777_216;
const _: () = {
    assert!(MAX_SCRUB_BYTES == MAX_DMA_LEN_BYTES);
};

/// Lifecycle state of a single slab slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotState {
    /// Available for allocation.
    Free,
    /// Currently live and owned by a caller.
    Allocated,
    /// Freed and held inside the FIFO quarantine ring before reuse.
    Quarantined,
}

/// Generation-checked opaque handle returned by [`SlabQuarantineState::alloc`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlabToken {
    /// Zero-based slot index.
    pub slot: u16,
    /// Exact generation assigned when this slot was allocated.
    pub generation: u64,
    /// Size class in bytes for this slab.
    pub class_size: u32,
}

/// Pure-safe model of an `ElyMalloc` slab page with FIFO quarantine and
/// monotonic per-slot generation counters to prevent double-free and UAF.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlabQuarantineState {
    class_size: u32,
    states: Vec<SlotState>,
    generations: Vec<u64>,
    quarantine_cap: usize,
    quarantine_ring: Vec<u16>,
}

impl SlabQuarantineState {
    /// Creates a new slab/quarantine model with validated class size and capacities.
    pub fn new(
        class_size: u32,
        slot_count: usize,
        quarantine_cap: usize,
    ) -> Result<Self, RattleTargetError> {
        if !class_size.is_power_of_two()
            || !(MIN_SLAB_CLASS_BYTES..=MAX_SLAB_CLASS_BYTES).contains(&class_size)
        {
            return Err(RattleTargetError::SlabError(
                "class_size must be a power of two in 16..=2048",
            ));
        }
        if slot_count == 0 || slot_count > MAX_SLAB_SLOTS {
            return Err(RattleTargetError::SlabError(
                "slot_count must be within 1..=MAX_SLAB_SLOTS",
            ));
        }
        if quarantine_cap == 0
            || quarantine_cap > MAX_QUARANTINE_DEPTH
            || quarantine_cap > slot_count
        {
            return Err(RattleTargetError::SlabError(
                "quarantine_cap must be within 1..=min(MAX_QUARANTINE_DEPTH, slot_count)",
            ));
        }
        Ok(Self {
            class_size,
            states: vec![SlotState::Free; slot_count],
            generations: vec![0u64; slot_count],
            quarantine_cap,
            quarantine_ring: Vec::with_capacity(quarantine_cap),
        })
    }

    /// Returns the number of currently free slots.
    #[must_use]
    pub fn free_count(&self) -> usize {
        self.states
            .iter()
            .filter(|&&s| s == SlotState::Free)
            .count()
    }

    /// Returns the number of currently allocated slots.
    #[must_use]
    pub fn allocated_count(&self) -> usize {
        self.states
            .iter()
            .filter(|&&s| s == SlotState::Allocated)
            .count()
    }

    /// Returns the number of currently quarantined slots.
    #[must_use]
    pub fn quarantined_count(&self) -> usize {
        self.states
            .iter()
            .filter(|&&s| s == SlotState::Quarantined)
            .count()
    }

    /// Checks the exact slab conservation, FIFO length, and uniqueness invariants.
    #[must_use]
    pub fn invariants_hold(&self) -> bool {
        let total = self.free_count() + self.allocated_count() + self.quarantined_count();
        if total != self.states.len() {
            return false;
        }
        if self.quarantine_ring.len() != self.quarantined_count()
            || self.quarantine_ring.len() > self.quarantine_cap
        {
            return false;
        }
        for (i, &slot) in self.quarantine_ring.iter().enumerate() {
            let idx = usize::from(slot);
            if idx >= self.states.len() || self.states[idx] != SlotState::Quarantined {
                return false;
            }
            if self.quarantine_ring[i + 1..].contains(&slot) {
                return false;
            }
        }
        true
    }

    /// Allocates one `Free` slot, bumping its generation monotonically.
    pub fn alloc(&mut self) -> Result<SlabToken, RattleTargetError> {
        let Some(idx) = self.states.iter().position(|&s| s == SlotState::Free) else {
            return Err(RattleTargetError::SlabError("slab exhausted"));
        };
        let next_gen = self.generations[idx]
            .checked_add(1)
            .ok_or(RattleTargetError::SlabError("slot generation overflow"))?;
        self.generations[idx] = next_gen;
        self.states[idx] = SlotState::Allocated;
        let slot = u16::try_from(idx)
            .map_err(|_| RattleTargetError::SlabError("slot index exceeds u16"))?;
        Ok(SlabToken {
            slot,
            generation: next_gen,
            class_size: self.class_size,
        })
    }

    /// Frees an `Allocated` token into the FIFO quarantine ring.
    ///
    /// Rejects wrong class size, out-of-range slots, double-free, and stale
    /// generation tokens. Drains the oldest quarantined slot when the ring is full.
    pub fn free(&mut self, token: SlabToken) -> Result<(), RattleTargetError> {
        if token.class_size != self.class_size {
            return Err(RattleTargetError::SlabError("token class_size mismatch"));
        }
        let idx = usize::from(token.slot);
        let Some(&state) = self.states.get(idx) else {
            return Err(RattleTargetError::SlabError("token slot out of bounds"));
        };
        if state != SlotState::Allocated {
            return Err(RattleTargetError::SlabError(
                "double-free or freeing non-allocated slot",
            ));
        }
        if self.generations[idx] != token.generation {
            return Err(RattleTargetError::SlabError("stale token generation"));
        }
        if self.quarantine_ring.len() == self.quarantine_cap {
            let evicted = self.quarantine_ring.remove(0);
            let eidx = usize::from(evicted);
            self.generations[eidx] = self.generations[eidx]
                .checked_add(1)
                .ok_or(RattleTargetError::SlabError("slot generation overflow"))?;
            self.states[eidx] = SlotState::Free;
        }
        self.states[idx] = SlotState::Quarantined;
        self.quarantine_ring.push(token.slot);
        Ok(())
    }

    /// Drains all quarantined slots back to `Free`, bumping each generation so
    /// previously freed tokens remain permanently invalid.
    pub fn flush_quarantine(&mut self) -> Result<usize, RattleTargetError> {
        let count = self.quarantine_ring.len();
        for slot in self.quarantine_ring.drain(..) {
            let idx = usize::from(slot);
            self.generations[idx] = self.generations[idx]
                .checked_add(1)
                .ok_or(RattleTargetError::SlabError("slot generation overflow"))?;
            self.states[idx] = SlotState::Free;
        }
        Ok(count)
    }
}

/// Vector ISA used by a memory-scrubber kernel contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrubIsa {
    /// x86-64 AVX-512 (64-byte zmm vectors).
    Avx512,
    /// AArch64 NEON (16-byte vectors).
    Neon,
    /// AArch64 SVE (`16..=256`-byte scalable vectors, step 16).
    Sve,
    /// RISC-V RVV 1.0 (`16..=256`-byte power-of-two vectors, `VLEN = 128..=2048`).
    Rvv,
}

/// Contract specification for an AVX-512 / NEON / SVE / RVV memory-scrubber kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubKernelSpec {
    /// Target architecture.
    pub arch: TargetArch,
    /// SIMD instruction set used to zero memory.
    pub isa: ScrubIsa,
    /// Physical or virtual base address (aligned to `vector_bytes`).
    pub base_addr: u64,
    /// Byte length to scrub (`1..=MAX_SCRUB_BYTES`, multiple of `vector_bytes`).
    pub len_bytes: u64,
    /// Vector width in bytes.
    pub vector_bytes: u16,
    /// Must be `true` (visibility fence before allocator/DMA reuse).
    pub requires_fence: bool,
    /// Optional DMA direction asserted before recycling a buffer.
    pub dma_direction: Option<DmaDirection>,
    /// Optional AArch64 stack-pointer sample verifying AAPCS64 alignment.
    pub aarch64_sp_sample: u64,
    /// Optional AArch64 MTE `(ptr_tag, mem_tag, tco)` tuple checked via `elysian-aarch64-model`.
    pub aarch64_mte: Option<(u8, u8, bool)>,
    /// Whether SVE predicate clobbers are declared (required for [`ScrubIsa::Sve`]).
    pub declares_sve_predicates: bool,
}

/// Validated execution plan derived from a [`ScrubKernelSpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScrubPlan {
    /// Number of full SIMD vector stores emitted.
    pub vector_iters: u64,
    /// Total scrubbed bytes.
    pub scrubbed_bytes: u64,
    /// Vector width in bytes.
    pub vector_bytes: u16,
}

/// Validates a memory-scrubber kernel contract against `elysian-x86-model-oracle`,
/// `elysian-aarch64-model`, and `elysian-riscv64-model` constraints.
pub fn validate_scrub_kernel(spec: &ScrubKernelSpec) -> Result<ScrubPlan, RattleTargetError> {
    if !spec.requires_fence {
        return Err(RattleTargetError::ScrubError(
            "scrubber kernel must emit a visibility fence before reuse",
        ));
    }
    if spec.len_bytes == 0 || spec.len_bytes > MAX_SCRUB_BYTES {
        return Err(RattleTargetError::ScrubError(
            "len_bytes must be within 1..=MAX_SCRUB_BYTES",
        ));
    }

    match (spec.arch, spec.isa) {
        (TargetArch::X86_64, ScrubIsa::Avx512) => {
            if spec.vector_bytes != 64 {
                return Err(RattleTargetError::ScrubError(
                    "AVX-512 scrubber requires 64-byte vector width",
                ));
            }
            if matches!(spec.dma_direction, Some(DmaDirection::HostToDevice)) {
                return Err(RattleTargetError::ScrubError(
                    "cannot scrub buffer currently marked HostToDevice",
                ));
            }
        }
        (TargetArch::AArch64, ScrubIsa::Neon) => {
            if spec.vector_bytes != 16 {
                return Err(RattleTargetError::ScrubError(
                    "NEON scrubber requires 16-byte vector width",
                ));
            }
            SimdContract::Neon128
                .validate()
                .map_err(|_| RattleTargetError::ScrubError("NEON SIMD contract invalid"))?;
            validate_aarch64_scrub_extras(spec)?;
        }
        (TargetArch::AArch64, ScrubIsa::Sve) => {
            if !(SVE_MIN_VL_BYTES..=SVE_MAX_VL_BYTES).contains(&spec.vector_bytes)
                || !spec.vector_bytes.is_power_of_two()
                || !spec.vector_bytes.is_multiple_of(16)
            {
                return Err(RattleTargetError::ScrubError(
                    "SVE scrubber requires power-of-two vector width in 16..=256 (step 16)",
                ));
            }
            SimdContract::Sve {
                vl_bytes: spec.vector_bytes,
                declares_predicates: spec.declares_sve_predicates,
            }
            .validate()
            .map_err(|_| RattleTargetError::ScrubError("SVE SIMD contract invalid"))?;
            validate_aarch64_scrub_extras(spec)?;
        }
        (TargetArch::RiscV64, ScrubIsa::Rvv) => {
            if !(16..=256).contains(&spec.vector_bytes) || !spec.vector_bytes.is_power_of_two() {
                return Err(RattleTargetError::ScrubError(
                    "RVV scrubber requires power-of-two vector width in 16..=256",
                ));
            }
            if matches!(spec.dma_direction, Some(DmaDirection::HostToDevice)) {
                return Err(RattleTargetError::ScrubError(
                    "cannot scrub buffer currently marked HostToDevice",
                ));
            }
            let vlen_bits = u32::from(spec.vector_bytes) * 8;
            let cfg = validate_vlen_elen(vlen_bits, 64)
                .map_err(|_| RattleTargetError::ScrubError("RVV VLEN/ELEN config invalid"))?;
            let _ = compute_vlmax(cfg, Sew::E64, Lmul::M1)
                .map_err(|_| RattleTargetError::ScrubError("RVV VLMAX computation failed"))?;
        }
        _ => {
            return Err(RattleTargetError::ScrubError(
                "scrub ISA does not match target architecture",
            ));
        }
    }

    let vw = u64::from(spec.vector_bytes);
    if !spec.base_addr.is_multiple_of(vw) || !spec.len_bytes.is_multiple_of(vw) {
        return Err(RattleTargetError::ScrubError(
            "base_addr and len_bytes must be aligned to vector_bytes",
        ));
    }
    let end_excl = spec
        .base_addr
        .checked_add(spec.len_bytes)
        .ok_or(RattleTargetError::ScrubError("scrub range overflow"))?;
    if end_excl - 1 > MAX_PHYS_ADDR {
        return Err(RattleTargetError::ScrubError(
            "scrub range exceeds architectural physical address width",
        ));
    }
    Ok(ScrubPlan {
        vector_iters: spec.len_bytes / vw,
        scrubbed_bytes: spec.len_bytes,
        vector_bytes: spec.vector_bytes,
    })
}

fn validate_aarch64_scrub_extras(spec: &ScrubKernelSpec) -> Result<(), RattleTargetError> {
    if !spec.aarch64_sp_sample.is_multiple_of(AAPCS64_SP_ALIGN) {
        return Err(RattleTargetError::ScrubError(
            "AArch64 SP sample violates AAPCS64 16-byte alignment",
        ));
    }
    if let Some((ptr_tag, mem_tag, tco)) = spec.aarch64_mte {
        check_mte_access(ptr_tag, mem_tag, tco)
            .map_err(|_| RattleTargetError::ScrubError("AArch64 MTE tag check failed"))?;
    }
    if !barrier_orders(AccessKind::Store, AccessKind::Store, BarrierOp::DsbIsh) {
        return Err(RattleTargetError::ScrubError(
            "AArch64 DSB ISH barrier invariant failed",
        ));
    }
    Ok(())
}

/// Pure-safe reference implementation of a validated memory-scrubber kernel.
pub fn scrub_buffer_safe(
    spec: &ScrubKernelSpec,
    buf: &mut [u8],
) -> Result<ScrubPlan, RattleTargetError> {
    let plan = validate_scrub_kernel(spec)?;
    if buf.len() as u64 != spec.len_bytes {
        return Err(RattleTargetError::ScrubError(
            "buffer length does not match spec.len_bytes",
        ));
    }
    let step = usize::from(plan.vector_bytes);
    for chunk in buf.chunks_exact_mut(step) {
        chunk.fill(0);
    }
    Ok(plan)
}
