//! Pure-safe VMM parity subsystem models (`M46.6`, `DAB-1948`).
//!
//! Composes `rutabaga_gfx`-style GPU policy, xHCI USB ring/DMA validation,
//! SMM `pflash` tamper resistance, a single-word atomic parity latch, and a
//! 4-point `M46` audit evaluator alongside `elysian-vmm`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit;
pub mod gfx;
pub mod latch;
pub mod pflash;
pub mod xhci;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use audit::{AuditPoint, AuditReport, AuditStatus, evaluate_m46_audit};
pub use gfx::{
    GfxCapset, GfxController, GfxError, GfxResource, MAX_GFX_RESOURCE_BYTES, MAX_GFX_RESOURCES,
    checked_resource_bytes, is_capset_allowed,
};
pub use latch::{AtomicVmmParityState, VmmParitySnapshot};
pub use pflash::{
    FlashLockMode, MAX_PFLASH_BYTES, PFLASH_SECTOR_BYTES, PflashController, PflashError,
    pflash_write_permitted,
};
pub use xhci::{
    MAX_TRB_RING_LEN, MAX_XHCI_SLOTS, TrbDesc, XhciController, XhciError, advance_trb_index,
    dma_range_valid,
};

/// Bundled parity devices attached alongside an `elysian_vmm::ElysianVmm`.
#[derive(Debug)]
pub struct VmmParitySubsystem {
    /// Virtual GPU policy/resource controller (`rutabaga_gfx` parity model).
    pub gfx: GfxController,
    /// Virtual xHCI USB controller model.
    pub xhci: XhciController,
    /// SMM-protected UEFI `pflash` tamper-resistance model.
    pub pflash: PflashController,
    /// Shared single-word atomic parity latch.
    pub latch: AtomicVmmParityState,
}

impl Default for VmmParitySubsystem {
    fn default() -> Self {
        Self::new(4 * 1024 * 1024)
    }
}

impl VmmParitySubsystem {
    /// Constructs a new parity bundle with a bounded `pflash` image size.
    #[must_use]
    pub fn new(pflash_bytes: usize) -> Self {
        Self {
            gfx: GfxController::new(),
            xhci: XhciController::new(),
            pflash: PflashController::new(pflash_bytes),
            latch: AtomicVmmParityState::new(),
        }
    }

    /// Synchronizes an absorbing detach across GPU, xHCI, and atomic latch.
    pub fn detach_all(&mut self) -> VmmParitySnapshot {
        self.gfx.detach();
        self.xhci.surprise_detach();
        self.latch.detach_all()
    }

    /// Irreversibly locks SMM `pflash` across both controller and atomic latch.
    pub fn lock_pflash(&mut self) -> VmmParitySnapshot {
        self.pflash.lock_down();
        self.latch.lock_pflash()
    }
}
