//! Qwen LLM and TTS streaming weight-shard prefetch planner, KV-cache pinning
//! budget verifier, GPUDirect NVMe-to-VRAM fallback oracle, and lock-free
//! shard-prefetch state latch (`DAB-545`).
//!
//! Pure-safe `#![forbid(unsafe_code)]`, zero external dependencies.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};

use crate::TransportClass;

/// Maximum lookahead window permitted in a single streaming shard prefetch plan.
pub const MAX_PREFETCH_WINDOW: usize = 8;
/// Maximum shards permitted in a single model manifest.
pub const MAX_SHARD_COUNT: u32 = 1024;
/// Basis-point denominator (`10_000` = `100.00%`).
pub const BPS_DENOM: u32 = 10_000;

/// Qwen workload family served by the streaming prefetch planner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QwenModelKind {
    /// Autoregressive Qwen LLM text/code inference.
    QwenLlm,
    /// Streaming Qwen TTS acoustic/vocoder synthesis.
    QwenTts,
}

/// Validation failure emitted by prefetch planning or KV-cache budgeting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefetchError {
    /// Zero shards, zero window, zero shard size, or cursor past manifest end.
    InvalidManifest,
    /// Arithmetic overflow while computing shard or reservation sizes.
    Overflow,
    /// Not enough free VRAM for even a single shard.
    InsufficientVram,
    /// Fixed reservations exceed total VRAM or ratio exceeds `10_000` bps.
    InvalidBudget,
    /// Actual transport diverged from policy or violated zero-copy contract.
    OracleMismatch,
}

/// Deterministic streaming shard prefetch window plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefetchPlan {
    /// Workload family.
    pub model: QwenModelKind,
    /// Inclusive first shard index to prefetch.
    pub start_shard: u32,
    /// Exclusive end shard index (`<= total_shards`).
    pub end_shard_exclusive: u32,
    /// Total bytes reserved for this prefetch window (`<= avail_vram_bytes`).
    pub planned_bytes: u64,
}

/// Plans a bounded lookahead weight-shard prefetch window for Qwen LLM/TTS
/// streaming, clamping to remaining shards, [`MAX_PREFETCH_WINDOW`], and
/// available VRAM without arithmetic overflow.
pub fn plan_shard_prefetch(
    model: QwenModelKind,
    total_shards: u32,
    cursor_shard: u32,
    requested_window: usize,
    shard_bytes: u64,
    avail_vram_bytes: u64,
) -> Result<PrefetchPlan, PrefetchError> {
    if total_shards == 0
        || total_shards > MAX_SHARD_COUNT
        || cursor_shard >= total_shards
        || requested_window == 0
        || shard_bytes == 0
    {
        return Err(PrefetchError::InvalidManifest);
    }

    let max_by_vram = avail_vram_bytes / shard_bytes;
    if max_by_vram == 0 {
        return Err(PrefetchError::InsufficientVram);
    }

    let remaining = u64::from(total_shards - cursor_shard);
    let win_cap = requested_window.min(MAX_PREFETCH_WINDOW) as u64;
    let count = remaining.min(win_cap).min(max_by_vram);
    let count_u32 = u32::try_from(count).map_err(|_| PrefetchError::Overflow)?;
    let end_shard_exclusive = cursor_shard
        .checked_add(count_u32)
        .ok_or(PrefetchError::Overflow)?;
    let planned_bytes = count
        .checked_mul(shard_bytes)
        .ok_or(PrefetchError::Overflow)?;

    Ok(PrefetchPlan {
        model,
        start_shard: cursor_shard,
        end_shard_exclusive,
        planned_bytes,
    })
}

/// VRAM reservation inputs for [`verify_kv_pin_budget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvPinBudget {
    /// Total device VRAM capacity (bytes).
    pub total_vram_bytes: u64,
    /// Bytes reserved for resident model weights.
    pub weight_reserved_bytes: u64,
    /// Bytes reserved for TTS audio/vocoder buffers.
    pub tts_audio_reserved_bytes: u64,
    /// Mandatory allocator/driver safety headroom (bytes).
    pub headroom_bytes: u64,
    /// Caller's requested pinned KV-cache size (bytes).
    pub requested_kv_bytes: u64,
    /// Hard cap on pinned KV cache as basis points of total VRAM (`0..=10_000`).
    pub max_kv_pin_ratio_bps: u32,
}

/// Verified KV-cache pinning allocation split between VRAM and NVMe spill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvPinVerdict {
    /// VRAM remaining after weights, TTS audio, and safety headroom.
    pub usable_vram_bytes: u64,
    /// Effective pinned KV cap after applying ratio limit.
    pub effective_cap_bytes: u64,
    /// Approved pinned KV bytes kept resident in VRAM.
    pub approved_kv_bytes: u64,
    /// Remainder that must spill to NVMe-backed paged storage.
    pub spill_to_nvme_bytes: u64,
}

/// Verifies a Qwen LLM/TTS KV-cache pinning request without over-committing VRAM.
pub fn verify_kv_pin_budget(budget: KvPinBudget) -> Result<KvPinVerdict, PrefetchError> {
    if budget.max_kv_pin_ratio_bps > BPS_DENOM {
        return Err(PrefetchError::InvalidBudget);
    }
    let reserved = budget
        .weight_reserved_bytes
        .checked_add(budget.tts_audio_reserved_bytes)
        .and_then(|s| s.checked_add(budget.headroom_bytes))
        .ok_or(PrefetchError::Overflow)?;
    if reserved > budget.total_vram_bytes {
        return Err(PrefetchError::InvalidBudget);
    }

    let usable_vram_bytes = budget.total_vram_bytes - reserved;
    let ratio_cap = (u128::from(budget.total_vram_bytes) * u128::from(budget.max_kv_pin_ratio_bps))
        / u128::from(BPS_DENOM);
    let ratio_cap_u64 = ratio_cap.min(u128::from(u64::MAX)) as u64;
    let effective_cap_bytes = usable_vram_bytes.min(ratio_cap_u64);
    let approved_kv_bytes = budget.requested_kv_bytes.min(effective_cap_bytes);
    let spill_to_nvme_bytes = budget.requested_kv_bytes - approved_kv_bytes;

    Ok(KvPinVerdict {
        usable_vram_bytes,
        effective_cap_bytes,
        approved_kv_bytes,
        spill_to_nvme_bytes,
    })
}

/// Topology and fault inputs to [`resolve_nvme_to_vram_path`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FallbackInputs {
    /// PCIe BAR/MMIO poison (`0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`) observed.
    pub mmio_poisoned: bool,
    /// Endpoint quarantined by `AMD-Vi` `IO_PAGE_FAULT`.
    pub iommu_quarantined: bool,
    /// PCIe ACS / isolation verification passed.
    pub acs_ok: bool,
    /// Hardware exposes NVMe <-> GPU direct P2P BAR capability.
    pub nvme_p2p_capable: bool,
    /// Shard fits within approved VRAM headroom.
    pub fits_in_vram: bool,
    /// USB 3.x xHCI/UASP bridge path is present.
    pub usb_uasp_available: bool,
    /// Pinned host staging buffer pool is available.
    pub pinned_staging_available: bool,
    /// CPU bounce staging is available.
    pub cpu_bounce_available: bool,
}

/// Explicit reason explaining why a transfer fell back or was denied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackReason {
    /// Optimal direct NVMe-to-VRAM GPUDirect P2P selected.
    NoneDirectP2p,
    /// Hard-denied due to MMIO poison / hot-unplug fault.
    MmioPoisonDenied,
    /// Hard-denied due to IOMMU fault quarantine.
    IommuQuarantined,
    /// Hard-denied due to missing/failed ACS isolation.
    AcsIsolationFailed,
    /// Fell back because shard exceeded VRAM budget or P2P BAR unavailable.
    StagedVramOrBarUnavailable,
    /// Fell back to CPU bounce because pinned staging was unavailable.
    CpuBounceFallback,
    /// No legal fallback path available.
    NoSafePath,
}

/// Resolved GPUDirect NVMe-to-VRAM transfer policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedTransferPlan {
    /// Selected transport class.
    pub transport: TransportClass,
    /// Expected number of host RAM copies (`0` for `PcieP2p`).
    pub expected_host_copies: u32,
    /// Explanation for selection or denial.
    pub reason: FallbackReason,
}

/// Resolves the highest-performing legal NVMe-to-VRAM transfer path while
/// failing closed on MMIO poison, IOMMU quarantine, or ACS failures.
#[must_use]
pub const fn resolve_nvme_to_vram_path(inputs: FallbackInputs) -> ResolvedTransferPlan {
    if inputs.mmio_poisoned {
        return ResolvedTransferPlan {
            transport: TransportClass::Denied,
            expected_host_copies: 0,
            reason: FallbackReason::MmioPoisonDenied,
        };
    }
    if inputs.iommu_quarantined {
        return ResolvedTransferPlan {
            transport: TransportClass::Denied,
            expected_host_copies: 0,
            reason: FallbackReason::IommuQuarantined,
        };
    }
    if !inputs.acs_ok {
        return ResolvedTransferPlan {
            transport: TransportClass::Denied,
            expected_host_copies: 0,
            reason: FallbackReason::AcsIsolationFailed,
        };
    }
    if inputs.nvme_p2p_capable && inputs.fits_in_vram {
        return ResolvedTransferPlan {
            transport: TransportClass::PcieP2p,
            expected_host_copies: 0,
            reason: FallbackReason::NoneDirectP2p,
        };
    }
    if inputs.usb_uasp_available && inputs.pinned_staging_available {
        return ResolvedTransferPlan {
            transport: TransportClass::UsbUaspStaged,
            expected_host_copies: 1,
            reason: FallbackReason::StagedVramOrBarUnavailable,
        };
    }
    if inputs.cpu_bounce_available {
        return ResolvedTransferPlan {
            transport: TransportClass::CpuStaged,
            expected_host_copies: 2,
            reason: FallbackReason::CpuBounceFallback,
        };
    }
    ResolvedTransferPlan {
        transport: TransportClass::Denied,
        expected_host_copies: 0,
        reason: FallbackReason::NoSafePath,
    }
}

/// Verifies that runtime execution honored the resolved GPUDirect plan and
/// zero-copy invariant.
pub const fn verify_qwen_fallback_oracle(
    plan: ResolvedTransferPlan,
    actual_transport: TransportClass,
    actual_host_copies: u32,
) -> Result<(), PrefetchError> {
    if (plan.transport as u8) != (actual_transport as u8) {
        return Err(PrefetchError::OracleMismatch);
    }
    if matches!(plan.transport, TransportClass::PcieP2p) && actual_host_copies != 0 {
        return Err(PrefetchError::OracleMismatch);
    }
    if !matches!(
        plan.transport,
        TransportClass::PcieP2p | TransportClass::Denied
    ) && actual_host_copies == 0
    {
        return Err(PrefetchError::OracleMismatch);
    }
    Ok(())
}

/// Monotonic shard prefetch slot state (`Idle -> Prefetching -> Resident -> FaultedOrEvicted`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardPrefetchState {
    /// Slot unused.
    Idle = 0,
    /// DMA prefetch in flight.
    Prefetching = 1,
    /// Shard resident and ready for inference.
    Resident = 2,
    /// Evicted or faulted; permanently latched so stale DMA cannot resurrect it.
    FaultedOrEvicted = 3,
}

impl ShardPrefetchState {
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Idle,
            1 => Self::Prefetching,
            2 => Self::Resident,
            _ => Self::FaultedOrEvicted,
        }
    }
}

/// Lock-free shard prefetch state latch where eviction/fault permanently
/// dominates concurrent completion transitions.
pub struct AtomicShardPrefetchState {
    state: AtomicU8,
}

impl Default for AtomicShardPrefetchState {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicShardPrefetchState {
    /// Creates a slot in [`ShardPrefetchState::Idle`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(ShardPrefetchState::Idle as u8),
        }
    }

    /// Reads the current shard slot state with `Acquire` ordering.
    #[must_use]
    pub fn state(&self) -> ShardPrefetchState {
        ShardPrefetchState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Advances monotonically toward `target` (cannot clear `FaultedOrEvicted`).
    pub fn advance_to(&self, target: ShardPrefetchState) -> ShardPrefetchState {
        let raw = target as u8;
        let prev = self.state.fetch_max(raw, Ordering::AcqRel);
        ShardPrefetchState::from_u8(prev.max(raw))
    }

    /// Marks the shard permanently faulted/evicted.
    pub fn fault_or_evict(&self) -> ShardPrefetchState {
        self.advance_to(ShardPrefetchState::FaultedOrEvicted)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn prefetch_planner_clamps_to_window_manifest_and_vram() {
        let p = plan_shard_prefetch(QwenModelKind::QwenLlm, 32, 30, 8, 512, 4096).unwrap();
        assert_eq!(p.start_shard, 30);
        assert_eq!(p.end_shard_exclusive, 32);
        assert_eq!(p.planned_bytes, 1024);

        let vram_limited =
            plan_shard_prefetch(QwenModelKind::QwenTts, 16, 0, 8, 1024, 3000).unwrap();
        assert_eq!(vram_limited.end_shard_exclusive, 2);
        assert_eq!(vram_limited.planned_bytes, 2048);

        assert_eq!(
            plan_shard_prefetch(QwenModelKind::QwenLlm, 8, 0, 4, 4096, 1024),
            Err(PrefetchError::InsufficientVram)
        );
        assert_eq!(
            plan_shard_prefetch(QwenModelKind::QwenLlm, 8, 8, 4, 1024, 8192),
            Err(PrefetchError::InvalidManifest)
        );
    }

    #[test]
    fn kv_pin_budget_splits_approved_and_nvme_spill() {
        let verdict = verify_kv_pin_budget(KvPinBudget {
            total_vram_bytes: 24_000,
            weight_reserved_bytes: 12_000,
            tts_audio_reserved_bytes: 2_000,
            headroom_bytes: 2_000,
            requested_kv_bytes: 10_000,
            max_kv_pin_ratio_bps: 2_500, // 25% of 24_000 = 6_000
        })
        .unwrap();
        assert_eq!(verdict.usable_vram_bytes, 8_000);
        assert_eq!(verdict.effective_cap_bytes, 6_000);
        assert_eq!(verdict.approved_kv_bytes, 6_000);
        assert_eq!(verdict.spill_to_nvme_bytes, 4_000);

        assert_eq!(
            verify_kv_pin_budget(KvPinBudget {
                total_vram_bytes: 10_000,
                weight_reserved_bytes: 9_000,
                tts_audio_reserved_bytes: 1_000,
                headroom_bytes: 1,
                requested_kv_bytes: 500,
                max_kv_pin_ratio_bps: 5_000,
            }),
            Err(PrefetchError::InvalidBudget)
        );
    }

    #[test]
    fn fallback_oracle_fails_closed_on_poison_quarantine_and_acs() {
        let ok = FallbackInputs {
            mmio_poisoned: false,
            iommu_quarantined: false,
            acs_ok: true,
            nvme_p2p_capable: true,
            fits_in_vram: true,
            usb_uasp_available: true,
            pinned_staging_available: true,
            cpu_bounce_available: true,
        };
        let p2p = resolve_nvme_to_vram_path(ok);
        assert_eq!(p2p.transport, TransportClass::PcieP2p);
        assert_eq!(p2p.expected_host_copies, 0);
        assert_eq!(
            verify_qwen_fallback_oracle(p2p, TransportClass::PcieP2p, 0),
            Ok(())
        );
        assert_eq!(
            verify_qwen_fallback_oracle(p2p, TransportClass::PcieP2p, 1),
            Err(PrefetchError::OracleMismatch)
        );

        let mut poison = ok;
        poison.mmio_poisoned = true;
        assert_eq!(
            resolve_nvme_to_vram_path(poison).reason,
            FallbackReason::MmioPoisonDenied
        );

        let mut no_vram = ok;
        no_vram.fits_in_vram = false;
        let uasp = resolve_nvme_to_vram_path(no_vram);
        assert_eq!(uasp.transport, TransportClass::UsbUaspStaged);
        assert_eq!(
            verify_qwen_fallback_oracle(uasp, TransportClass::UsbUaspStaged, 1),
            Ok(())
        );

        let mut cpu_only = no_vram;
        cpu_only.pinned_staging_available = false;
        assert_eq!(
            resolve_nvme_to_vram_path(cpu_only).transport,
            TransportClass::CpuStaged
        );
    }

    #[test]
    fn shard_prefetch_state_eviction_dominates_resident() {
        let slot = AtomicShardPrefetchState::new();
        assert_eq!(slot.state(), ShardPrefetchState::Idle);
        assert_eq!(
            slot.advance_to(ShardPrefetchState::Prefetching),
            ShardPrefetchState::Prefetching
        );
        assert_eq!(slot.fault_or_evict(), ShardPrefetchState::FaultedOrEvicted);
        assert_eq!(
            slot.advance_to(ShardPrefetchState::Resident),
            ShardPrefetchState::FaultedOrEvicted
        );
    }
}
