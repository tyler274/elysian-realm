//! Clean-room `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` zero-copy
//! waveform cursor, 120 fps viewport math, and die/floorplan/ILA render IR.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod floorplan;
pub mod latch;
pub mod waveform;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use floorplan::{
    DieBounds, IlaMarker, MAX_RENDER_COMMANDS, RenderBatch, RenderCommand, TileRect,
    build_tile_batch, rects_intersect,
};
pub use latch::{
    AtomicViewportLatch, MAX_VIEW_EPOCH, VIEW_PHASE_DETACHED, VIEW_PHASE_FAULTED,
    VIEW_PHASE_LOST_SURFACE, VIEW_PHASE_MOUNTED, VIEW_PHASE_SHIFT, VIEW_PHASE_STREAMING,
    ViewportPhase, ViewportSnapshot, pack_view_state, unpack_view_state,
};
pub use waveform::{
    FRAME_BUDGET_120FPS_NS, MAX_WAVEFORM_BYTES, SurfaceBackendStatus, ViewError, ViewportWindow,
    WaveformSlice, sample_to_x_px,
};
