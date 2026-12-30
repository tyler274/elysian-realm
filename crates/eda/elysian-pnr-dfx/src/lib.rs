//! Pure-safe Partial Reconfiguration (PR/DFX) floorplanner, static-locking
//! incremental P&R, partition-pin (PPLOC) boundary router, and frame-isolation
//! verifier (`DAB-1444`, `M26.4`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod floorplan;
pub mod pploc;
pub mod state;
pub mod static_lock;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use floorplan::{
    DEFAULT_FRAME_ALIGN, DeviceFloorplan, FloorplanError, FrameOwner, FrameSpan, MAX_FRAME_WORDS,
    MAX_GRID_DIM, MAX_PARTITIONS, PartitionSpec, Rect, SiteQuota, classify_frame_owner,
    is_frame_aligned, is_on_rect_perimeter, rects_overlap, spans_overlap, validate_floorplan,
};
pub use pploc::{
    BoundaryEdge, MAX_PPLOC_PINS, PplocDirection, PplocError, PplocPin, PplocRoute,
    validate_pploc_pins,
};
pub use state::{
    AtomicDfxPartitionState, DfxPhase, DfxStateSnapshot, MAX_DFX_EPOCH, is_legal_dfx_transition,
    pack_dfx_state, unpack_dfx_state,
};
pub use static_lock::{
    CellId, FrameAddr, LockOwner, LockedRoutePip, PipId, PlacedCell, ReconfigReceipt, ReconfigTx,
    StaticLockError, StaticLockTable, is_frame_write_permitted,
};
