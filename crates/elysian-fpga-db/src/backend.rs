//! Canonical [`FpgaVendorBackend`] trait and lock-free absorbing commit latch.

use alloc::vec::Vec;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::crc_ecc::EccStatus;
use crate::fasm::FasmFeature;
use crate::schema::{DeviceSpec, FpgaDbError, FpgaVendor};

/// Absorbing fault bit in [`AtomicDbCommitLatch`].
pub const DB_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Mask for the 32-bit commit counter in [`AtomicDbCommitLatch`].
pub const DB_COMMIT_MASK: u64 = 0xFFFF_FFFF;

/// Decomposed configuration frame address fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameAddrParts {
    /// Block type (CLB/IO/CLK=0, BRAM=1, CFG_CLB=2, etc.).
    pub block_type: u8,
    /// Half-die selector (`false` = Top, `true` = Bottom; always `false` on US+).
    pub top_bottom: bool,
    /// Clock region / row address.
    pub row: u8,
    /// Major tile column address.
    pub col: u16,
    /// Minor frame offset within the column.
    pub minor: u8,
}

/// Result report produced by [`FpgaVendorBackend::verify_bitstream`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitstreamReport {
    /// Device `IDCODE` observed in the bitstream.
    pub observed_idcode: u32,
    /// Total configuration packets parsed.
    pub packet_count: u32,
    /// Total configuration frames verified.
    pub frame_count: u32,
    /// `true` if packet CRC-32C matched.
    pub crc_ok: bool,
    /// Frame ECC verification status.
    pub ecc_status: EccStatus,
    /// Count of writes blocked because they targeted static-protected frames.
    pub protected_writes_blocked: u32,
}

/// Canonical vendor-neutral backend trait for FPGA device DBs, frame
/// addressing, FASM assembly, and fail-closed bitstream verification.
pub trait FpgaVendorBackend {
    /// Returns the vendor implemented by this backend.
    fn vendor(&self) -> FpgaVendor;
    /// Returns the canonical part names supported by this backend.
    fn supported_parts(&self) -> &'static [&'static str];
    /// Returns a validated [`DeviceSpec`] for `part`.
    fn device_spec(&self, part: &str) -> Result<DeviceSpec, FpgaDbError>;
    /// Encodes structured frame address fields into a raw 32-bit `FAR` word.
    fn encode_frame_addr(&self, part: &str, parts: FrameAddrParts) -> Result<u32, FpgaDbError>;
    /// Decodes a raw 32-bit `FAR` word into structured fields.
    fn decode_frame_addr(&self, part: &str, raw_far: u32) -> Result<FrameAddrParts, FpgaDbError>;
    /// Assembles validated FASM features into a CRC-verified binary bitstream.
    fn assemble_bitstream(
        &self,
        part: &str,
        features: &[FasmFeature],
    ) -> Result<Vec<u8>, FpgaDbError>;
    /// Verifies sync word, `IDCODE`, packet framing, protected frames, CRC-32C, and ECC.
    fn verify_bitstream(
        &self,
        part: &str,
        bitstream: &[u8],
    ) -> Result<BitstreamReport, FpgaDbError>;
}

/// Packs `(faulted, commits)` into a single `u64` word.
#[inline]
#[must_use]
pub const fn pack_db_latch(faulted: bool, commits: u32) -> u64 {
    (if faulted { DB_FAULT_BIT } else { 0 }) | (commits as u64)
}

/// Unpacks `(faulted, commits)` from a single `u64` word.
#[inline]
#[must_use]
pub const fn unpack_db_latch(word: u64) -> (bool, u32) {
    ((word & DB_FAULT_BIT) != 0, (word & DB_COMMIT_MASK) as u32)
}

/// Single-word lock-free latch tracking verified bitstream commits with an
/// absorbing verification-fault flag.
pub struct AtomicDbCommitLatch {
    state: AtomicU64,
}

impl AtomicDbCommitLatch {
    /// Creates a clean latch with zero commits.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Loads `(faulted, commits)` with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (bool, u32) {
        unpack_db_latch(self.state.load(Ordering::Acquire))
    }

    /// Records one verified commit (saturating at `u32::MAX`) while preserving any fault.
    pub fn record_commit(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, commits) = unpack_db_latch(cur);
            let next = pack_db_latch(faulted, commits.saturating_add(1));
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Latches the absorbing fault bit.
    pub fn latch_fault(&self) {
        self.state.fetch_or(DB_FAULT_BIT, Ordering::AcqRel);
    }
}

impl Default for AtomicDbCommitLatch {
    fn default() -> Self {
        Self::new()
    }
}
