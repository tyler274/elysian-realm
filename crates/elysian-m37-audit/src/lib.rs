//! Pure-safe `#![no_std]` Purple-Team security auditor for Milestone M37
//! (`DAB-1688`, `DAB-1213`).
//!
//! Models adversarial invariants across merged Tracks `96A` (kernel ALSA PCM
//! zero-copy `mmap` ring), `96B` (`elysian-pipewire-proto`), and `96C`
//! (`elysian-pipewire-graph`). Track `96D` (`elysian-jack-shim` and
//! `elysian-audio-session`) is in-flight and not yet audited here.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod checks;
pub mod latch;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use checks::{
    ALSA_MMAP_MAX_BUFFER_FRAMES, ALSA_MMAP_MAX_CHANNELS, ALSA_MMAP_MAX_SAMPLE_BYTES, M37AuditError,
    MAX_FDS_PER_MSG, MAX_GRAPH_EDGES, MAX_GRAPH_NODES, MAX_MSG_BYTES, MAX_POD_BYTES, MAX_POD_DEPTH,
    MAX_PROXIES, MAX_RESAMPLER_TAPS, MIN_RESAMPLER_TAPS, POD_ALIGN, PW_HEADER_BYTES, RATIO_MAX_Q16,
    RATIO_MIN_Q16, RATIO_ONE_Q16, SND_PCM_SYNC_PTR_ALLOWED_FLAGS, SND_PCM_SYNC_PTR_SIZE,
    check_alsa_mmap_sync_ptr, check_alsa_ptr_delta_wrap, check_graph_dag_admission,
    check_mixer_and_dll_bounds, check_proxy_id_allocation, check_pw_header_and_fd_budget,
    check_rt_priority_no_inversion, check_spa_pod_envelope, check_sync_ptr_atomic_order,
};
pub use latch::{AtomicM37AuditLatch, M37_FAULT_BIT};
