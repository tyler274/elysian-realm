//! Pure-safe FFI boundary validation, status mapping, SONAME resolution, and
//! lock-free packed `AtomicU64` ABI call ledger.

#![forbid(unsafe_code)]

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use elysian_cuda_ml_libs::{MlLibError, MlLibraryKind, library_contract};

/// Number of CUDA math/ML libraries exposed by this C-ABI facade.
pub const ABI_LIBRARY_COUNT: usize = 8;

/// Maximum element count permitted in a single C-ABI slice argument (`16M`).
pub const MAX_ABI_ELEMENTS: usize = 16777216;

/// Maximum byte span permitted in a single C-ABI slice argument (`128 MiB`).
pub const MAX_ABI_PTR_BYTES: usize = 134217728;

/// Bit width of each counter lane inside the packed `AtomicU64` ABI ledger word.
pub const ABI_LEDGER_BITS: u64 = 20;

/// Maximum counter value representable in one 20-bit lane (`(1 << 20) - 1`).
pub const ABI_LEDGER_MAX: u64 = 1048575;

/// Bit offset of the absorbing finalize latch inside the packed ledger word.
pub const ABI_FINALIZED_SHIFT: u64 = 63;

const LANE_MASK: u64 = ABI_LEDGER_MAX;
const FINALIZED_BIT: u64 = 1u64 << ABI_FINALIZED_SHIFT;

/// C-ABI status codes returned by every `elysian_*` entry point.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElysianAbiStatus {
    /// Call completed successfully.
    Ok = 0,
    /// Invalid dimension, option, or enum argument.
    InvalidArgument = 1,
    /// Required pointer argument was null.
    NullPointer = 2,
    /// Pointer address was not naturally aligned for its element type.
    MisalignedPointer = 3,
    /// Element count or byte span overflowed or exceeded safety bounds.
    Overflow = 4,
    /// Provided buffer length was smaller than required.
    BufferTooSmall = 5,
    /// Numerical failure (non-finite value, singularity, or non-SPD matrix).
    NumericalFailure = 6,
    /// Requested operation or library/version combination is unsupported.
    Unsupported = 7,
    /// An internal Rust panic was caught at the `extern "C"` boundary.
    PanicCaught = 8,
    /// The global ABI dispatch ledger was already finalized.
    Finalized = 9,
}

/// Validates a raw pointer address, alignment, element count, and byte span
/// without dereferencing any memory.
pub const fn validate_ptr_range(
    addr: usize,
    len: usize,
    elem_size: usize,
    elem_align: usize,
) -> Result<usize, ElysianAbiStatus> {
    if addr == 0 {
        return Err(ElysianAbiStatus::NullPointer);
    }
    if elem_size == 0 || elem_align == 0 || !elem_align.is_power_of_two() {
        return Err(ElysianAbiStatus::InvalidArgument);
    }
    if !addr.is_multiple_of(elem_align) {
        return Err(ElysianAbiStatus::MisalignedPointer);
    }
    if len > MAX_ABI_ELEMENTS {
        return Err(ElysianAbiStatus::Overflow);
    }
    let Some(byte_len) = len.checked_mul(elem_size) else {
        return Err(ElysianAbiStatus::Overflow);
    };
    if byte_len > MAX_ABI_PTR_BYTES {
        return Err(ElysianAbiStatus::Overflow);
    }
    if addr.checked_add(byte_len).is_none() {
        return Err(ElysianAbiStatus::Overflow);
    }
    Ok(byte_len)
}

/// Maps a [`MlLibError`] into its stable C-ABI [`ElysianAbiStatus`] code.
#[must_use]
pub const fn map_ml_error(err: &MlLibError) -> ElysianAbiStatus {
    match err {
        MlLibError::InvalidDimension { .. } | MlLibError::InvalidCsr { .. } => {
            ElysianAbiStatus::InvalidArgument
        }
        MlLibError::BufferLengthMismatch { .. } => ElysianAbiStatus::BufferTooSmall,
        MlLibError::NumericalFailure { .. } => ElysianAbiStatus::NumericalFailure,
        MlLibError::Overflow { .. } => ElysianAbiStatus::Overflow,
        MlLibError::NvrtcError { .. } => ElysianAbiStatus::InvalidArgument,
        MlLibError::Unsupported { .. } => ElysianAbiStatus::Unsupported,
    }
}

/// Maps an integer C-ABI library ID (`0..8`) into [`MlLibraryKind`].
#[must_use]
pub const fn library_kind_from_id(id: u32) -> Option<MlLibraryKind> {
    match id {
        0 => Some(MlLibraryKind::Cublas),
        1 => Some(MlLibraryKind::CublasLt),
        2 => Some(MlLibraryKind::Cudnn),
        3 => Some(MlLibraryKind::Cufft),
        4 => Some(MlLibraryKind::Curand),
        5 => Some(MlLibraryKind::Cusparse),
        6 => Some(MlLibraryKind::Cusolver),
        7 => Some(MlLibraryKind::Nvrtc),
        _ => None,
    }
}

/// Returns the static SONAME string for a library ID and CUDA major (`12` or `13`).
#[must_use]
pub const fn library_soname_cstr(id: u32, cuda_major: u32) -> Option<&'static str> {
    let Some(kind) = library_kind_from_id(id) else {
        return None;
    };
    let contract = library_contract(kind);
    match cuda_major {
        12 => Some(contract.soname_cuda12),
        13 => Some(contract.soname_cuda13),
        _ => None,
    }
}

/// Immutable snapshot of [`AbiCallLedger`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AbiLedgerSnapshot {
    /// Count of successful `extern "C"` calls.
    pub ok_calls: u64,
    /// Count of rejected/error `extern "C"` calls.
    pub err_calls: u64,
    /// Count of panics caught at the `extern "C"` boundary.
    pub caught_panics: u64,
    /// Non-zero once finalized.
    pub finalized: u8,
}

impl AbiLedgerSnapshot {
    /// Total recorded ABI calls across all three lanes.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.ok_calls + self.err_calls + self.caught_panics
    }
}

/// Packs three 20-bit counters and the finalized flag into one `u64` word.
#[must_use]
pub const fn pack_abi_ledger(ok: u64, err: u64, panics: u64, finalized: bool) -> u64 {
    let word = (ok & LANE_MASK)
        | ((err & LANE_MASK) << ABI_LEDGER_BITS)
        | ((panics & LANE_MASK) << (ABI_LEDGER_BITS * 2));
    if finalized {
        word | FINALIZED_BIT
    } else {
        word
    }
}

/// Unpacks a raw `u64` word into [`AbiLedgerSnapshot`].
#[must_use]
pub const fn unpack_abi_ledger(raw: u64) -> AbiLedgerSnapshot {
    AbiLedgerSnapshot {
        ok_calls: raw & LANE_MASK,
        err_calls: (raw >> ABI_LEDGER_BITS) & LANE_MASK,
        caught_panics: (raw >> (ABI_LEDGER_BITS * 2)) & LANE_MASK,
        finalized: if (raw & FINALIZED_BIT) != 0 { 1 } else { 0 },
    }
}

/// Pure single-step increment on lane `0` (ok), `1` (err), or `2` (panic).
#[must_use]
pub const fn abi_ledger_step(raw: u64, lane: u8) -> Option<u64> {
    if (raw & FINALIZED_BIT) != 0 || lane > 2 {
        return None;
    }
    let shift = (lane as u64) * ABI_LEDGER_BITS;
    let cur = (raw >> shift) & LANE_MASK;
    if cur >= ABI_LEDGER_MAX {
        return None;
    }
    Some(raw + (1u64 << shift))
}

/// Lock-free single-word C-ABI call ledger with an absorbing finalize latch.
#[derive(Debug)]
pub struct AbiCallLedger {
    state: AtomicU64,
}

impl Default for AbiCallLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl AbiCallLedger {
    /// Creates an empty, unfinalized ledger.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an empty, unfinalized ledger (non-`const` under Loom).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    fn record_lane(&self, lane: u8) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let Some(next) = abi_ledger_step(cur, lane) else {
                return false;
            };
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Records a call outcome based on [`ElysianAbiStatus`].
    pub fn record_status(&self, status: ElysianAbiStatus) -> bool {
        let lane = match status {
            ElysianAbiStatus::Ok => 0,
            ElysianAbiStatus::PanicCaught => 2,
            _ => 1,
        };
        self.record_lane(lane)
    }

    /// Latches the ledger into the finalized state and returns the frozen snapshot.
    pub fn finalize(&self) -> AbiLedgerSnapshot {
        let prev = self.state.fetch_or(FINALIZED_BIT, Ordering::AcqRel);
        unpack_abi_ledger(prev | FINALIZED_BIT)
    }

    /// Returns a consistent point-in-time snapshot.
    #[must_use]
    pub fn snapshot(&self) -> AbiLedgerSnapshot {
        unpack_abi_ledger(self.state.load(Ordering::Acquire))
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn ptr_range_validation_rejects_bad_inputs() {
        assert_eq!(
            validate_ptr_range(0, 4, 4, 4),
            Err(ElysianAbiStatus::NullPointer)
        );
        assert_eq!(
            validate_ptr_range(0x1002, 4, 4, 4),
            Err(ElysianAbiStatus::MisalignedPointer)
        );
        assert_eq!(
            validate_ptr_range(0x1000, MAX_ABI_ELEMENTS + 1, 4, 4),
            Err(ElysianAbiStatus::Overflow)
        );
        assert_eq!(validate_ptr_range(0x1000, 16, 4, 4), Ok(64));
        assert_eq!(
            validate_ptr_range(usize::MAX - 3, 2, 4, 4),
            Err(ElysianAbiStatus::Overflow)
        );
    }

    #[test]
    fn soname_and_ledger_work() {
        for id in 0..ABI_LIBRARY_COUNT as u32 {
            assert!(library_soname_cstr(id, 12).is_some());
            assert!(library_soname_cstr(id, 13).is_some());
            assert!(library_soname_cstr(id, 11).is_none());
        }
        assert!(library_soname_cstr(8, 12).is_none());

        let ledger = AbiCallLedger::new();
        assert!(ledger.record_status(ElysianAbiStatus::Ok));
        assert!(ledger.record_status(ElysianAbiStatus::NullPointer));
        assert!(ledger.record_status(ElysianAbiStatus::PanicCaught));
        let snap = ledger.finalize();
        assert_eq!(snap.finalized, 1);
        assert_eq!(snap.ok_calls, 1);
        assert_eq!(snap.err_calls, 1);
        assert_eq!(snap.caught_panics, 1);
        assert_eq!(snap.total(), 3);
        assert!(!ledger.record_status(ElysianAbiStatus::Ok));
    }
}
