//! Pure-safe descriptor types for Elysia-native extensions (`elysia-veh`
//! and `elysia-ntsync`).

use crate::error::ElysiaError;

/// Maximum VEH nesting depth permitted by Elysia Fast-VEH.
pub const MAX_VEH_DEPTH: u32 = 16;
/// Maximum `elysia-ntsync` wait handles per batch.
pub const MAX_NTSYNC_WAIT_OBJECTS: usize = 64;

/// Validated descriptor for configuring an `elysia-veh` Fast-VEH/Dual-GS slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElysiaVehDesc {
    /// Maximum exception nesting depth in `1..=16`.
    pub max_depth: u32,
    /// User `FS.BASE` segment value.
    pub fs_base: u64,
    /// User `GS.BASE` segment value.
    pub gs_base: u64,
}

impl ElysiaVehDesc {
    /// Validates and constructs an [`ElysiaVehDesc`].
    pub const fn new(max_depth: u32, fs_base: u64, gs_base: u64) -> Result<Self, ElysiaError> {
        if max_depth == 0 || max_depth > MAX_VEH_DEPTH {
            return Err(ElysiaError::einval());
        }
        Ok(Self {
            max_depth,
            fs_base,
            gs_base,
        })
    }
}

/// Validated descriptor for an `elysia-ntsync` synchronization object wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElysiaNtsyncDesc {
    /// Number of synchronization objects in `1..=64`.
    pub count: usize,
    /// Timeout in nanoseconds (`u64::MAX` for infinite wait).
    pub timeout_ns: u64,
    /// Wait-all semantics when `true`, wait-any when `false`.
    pub wait_all: bool,
}

impl ElysiaNtsyncDesc {
    /// Validates and constructs an [`ElysiaNtsyncDesc`].
    pub const fn new(count: usize, timeout_ns: u64, wait_all: bool) -> Result<Self, ElysiaError> {
        if count == 0 || count > MAX_NTSYNC_WAIT_OBJECTS {
            return Err(ElysiaError::einval());
        }
        Ok(Self {
            count,
            timeout_ns,
            wait_all,
        })
    }
}
