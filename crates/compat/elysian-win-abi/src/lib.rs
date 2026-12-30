//! Clean-room pure-safe capability probe, `#[repr(C)]` ABI layout contracts,
//! and automatic upstream Linux fallback router for native Elysia Windows/GDK
//! primitives (`DAB-1717`, Milestone M39.2).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod caps;
pub mod latch;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use caps::{
    ALL_NATIVE_CAPS, BackendRoute, CAP_DIRECT_STORAGE_P2P, CAP_DRM_EXPLICIT_SYNC_HDR,
    CAP_DUAL_TEB_FSGSBASE, CAP_FAST_VEH, CAP_NTSYNC_IOCP, CAP_RT_HIDRAW_DUALSENSE,
    CAP_VIRTUAL_ALLOC2_WATCH, CAP_ZFS_CASE_INSENSITIVE, HostKernelKind, MAX_HIDRAW_QUEUE_DEPTH,
    MAX_PLACEHOLDER_SPLITS, MAX_VEH_NESTING_DEPTH, MAX_WRITE_WATCH_PAGES, ScanoutTimingDesc,
    TebBasePair, WIN_ABI_MAGIC, WIN_ABI_VERSION, WinAbiDescriptor, WinAbiError, WinAbiRouteTable,
    WinPrimitive, WriteWatchRange, negotiate_descriptor, validate_hidraw_depth,
    validate_placeholder_range, validate_veh_depth,
};
pub use latch::{ABI_EPOCH_STEP, ABI_FAULT_BIT, ABI_READY_BIT, AtomicWinAbiLatch};
