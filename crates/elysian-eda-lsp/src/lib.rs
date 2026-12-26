//! Clean-room `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` incremental
//! EDA LSP query engine with CDC checks, port autofill, bounded HDL formatter,
//! and inline STA/resource code lenses.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cdc;
pub mod codelens;
pub mod format;
pub mod latch;
pub mod query;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use cdc::{
    CdcCrossing, CdcFinding, CdcSeverity, MIN_CDC_SYNC_STAGES, check_cdc_crossing, check_module_cdc,
};
pub use codelens::{
    CodeLensEntry, CodeLensStatus, ResourceUsage, SlackLensData, emit_resource_lens,
    emit_sta_slack_lens,
};
pub use format::{
    FormatError, MAX_FORMAT_BYTES, MAX_FORMAT_LINES, PortDecl, PortDirection, format_hdl,
    generate_instantiation,
};
pub use latch::{
    AtomicLspQueryLatch, LSP_PHASE_CANCELLED, LSP_PHASE_IDLE, LSP_PHASE_INDEXING,
    LSP_PHASE_POISONED, LSP_PHASE_READY, LSP_PHASE_SHIFT, LspQueryPhase, LspQuerySnapshot,
    MAX_LSP_EPOCH, pack_lsp_state, unpack_lsp_state,
};
pub use query::{MAX_CACHE_ENTRIES, QueryCache, QueryEntry, is_cache_entry_fresh};
