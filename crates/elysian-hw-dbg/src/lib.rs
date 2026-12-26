//! Clean-room pure-safe `#![no_std]` (`+ alloc`) hardware debugging stack
//! (`DAB-1451`, Milestone M27.7).
//!
//! Composes directly with [`elysian_probe`] for multi-TAP discovery, BSDL
//! boundary-scan, non-destructive frame readback, AXI/Wishbone/Avalon ILA/VIO
//! and clock-stepping IP, Ultra96-V2 CoreSight cross-triggering, and a native
//! Zed-compatible DAP frame server.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod cross_trigger;
pub mod dap;
pub mod discovery;
pub mod ila_vio;
pub mod latch;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use cross_trigger::{CrossTriggerMatrix, CrossTriggerRoute, MAX_CTI_CHANNELS, TriggerEndpoint};
pub use dap::{
    DapCommand, DapError, DapRequest, MAX_DAP_FRAME_BYTES, encode_dap_frame, parse_dap_frame,
    parse_dap_request,
};
pub use discovery::{
    BsdlCell, BsdlDirection, DiscoveredTap, DiscoveryError, FrameReadbackRequest, MAX_BSDL_CELLS,
    MAX_FRAME_READBACK_BYTES, MAX_TAP_COUNT, discover_tap_chain, validate_bsdl_cells,
    validate_frame_readback,
};
pub use ila_vio::{
    ClockStepController, DebugBusKind, IlaConfig, IlaCore, MAX_ILA_DEPTH, MAX_ILA_WIDTH, VioCore,
    emit_ila_rtl_stub, is_safe_rtl_ident, validate_ila_config,
};
pub use latch::{
    AtomicDebugRunLatch, DBG_EPOCH_SHIFT, DBG_STATE_MASK, DebugLatchError, DebugRunState,
    MAX_DBG_EPOCH, pack_debug_word, unpack_debug_word,
};
