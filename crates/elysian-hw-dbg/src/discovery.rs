//! Multi-TAP chain discovery, BSDL boundary-scan descriptor validation, and
//! non-destructive FPGA frame readback requests.

use alloc::vec::Vec;
use elysian_probe::mock::DebugProbe;

/// Maximum number of TAP devices scanned in one JTAG daisy chain.
pub const MAX_TAP_COUNT: usize = 16;

/// Maximum number of BSDL boundary-scan cells permitted per device.
pub const MAX_BSDL_CELLS: usize = 512;

/// Maximum permitted non-destructive frame readback byte length (16 MiB).
pub const MAX_FRAME_READBACK_BYTES: u64 = 16 * 1024 * 1024;

/// Discovered TAP device entry from an IEEE 1149.1 IDCODE scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveredTap {
    /// Zero-based chain index from TDO outward.
    pub index: usize,
    /// Validated IEEE 1149.1 32-bit IDCODE (`bit 0 == 1`, not `0xFFFFFFFF`).
    pub idcode: u32,
}

/// Errors produced by chain discovery, BSDL validation, or frame readback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryError {
    /// Probe reported a transport error.
    Probe,
    /// Chain returned zero valid TAP devices or exceeded [`MAX_TAP_COUNT`].
    InvalidChain,
    /// BSDL cell descriptor table is invalid or exceeds [`MAX_BSDL_CELLS`].
    InvalidBsdl,
    /// Frame readback request is malformed, destructive, poisoned, or oversized.
    InvalidReadback,
}

/// Returns `true` if `idcode` is a plausible IEEE 1149.1 32-bit IDCODE.
#[inline]
#[must_use]
pub const fn is_valid_idcode(idcode: u32) -> bool {
    idcode != 0 && idcode != u32::MAX && (idcode & 1) == 1
}

/// Performs a bounded IEEE 1149.1 IDCODE scan over `probe`, stopping at the
/// first `0x0000_0000` or `0xFFFF_FFFF` terminator or [`MAX_TAP_COUNT`].
pub fn discover_tap_chain<P: DebugProbe>(
    probe: &mut P,
    expected_count: usize,
) -> Result<Vec<DiscoveredTap>, DiscoveryError> {
    if expected_count == 0 || expected_count > MAX_TAP_COUNT {
        return Err(DiscoveryError::InvalidChain);
    }
    probe.reset_tap().map_err(|_| DiscoveryError::Probe)?;
    let num_bits = (expected_count as u32) * 32;
    let zeros = alloc::vec![0u8; expected_count * 4];
    let raw = probe
        .shift_dr(num_bits, &zeros)
        .map_err(|_| DiscoveryError::Probe)?;
    let mut found = Vec::new();
    for idx in 0..expected_count {
        let off = idx * 4;
        if off + 4 > raw.len() {
            return Err(DiscoveryError::InvalidChain);
        }
        let id = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        if !is_valid_idcode(id) {
            break;
        }
        found.push(DiscoveredTap {
            index: idx,
            idcode: id,
        });
    }
    if found.is_empty() {
        return Err(DiscoveryError::InvalidChain);
    }
    Ok(found)
}

/// Boundary-scan cell direction matching BSDL `input` / `output2` / `output3` / `control`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BsdlDirection {
    /// Sample-only input cell.
    Input,
    /// Output cell.
    Output,
    /// Bidirectional cell.
    Bidir,
    /// Output-enable control cell.
    Control,
}

/// Validated BSDL boundary-scan cell record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BsdlCell {
    /// Cell index within the boundary-scan register.
    pub cell_index: u16,
    /// Logical pin direction.
    pub direction: BsdlDirection,
    /// Safe value driven during `EXTEST`/`SAMPLE` (`0` or `1`).
    pub safe_value: u8,
}

/// Validates a bounded BSDL boundary-scan cell list (unique contiguous indices,
/// safe values strictly `0` or `1`).
pub fn validate_bsdl_cells(cells: &[BsdlCell]) -> Result<(), DiscoveryError> {
    if cells.is_empty() || cells.len() > MAX_BSDL_CELLS {
        return Err(DiscoveryError::InvalidBsdl);
    }
    for (idx, cell) in cells.iter().enumerate() {
        if cell.cell_index as usize != idx || cell.safe_value > 1 {
            return Err(DiscoveryError::InvalidBsdl);
        }
    }
    Ok(())
}

/// Non-destructive FPGA configuration frame readback request descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameReadbackRequest {
    /// Starting configuration frame address (`0xFFFF_FFFF` rejected).
    pub frame_addr: u32,
    /// Number of bytes to read back (`1..=MAX_FRAME_READBACK_BYTES`, 4-byte aligned).
    pub byte_len: u64,
    /// Must strictly be `true` to forbid destructive writes via readback paths.
    pub read_only: bool,
    /// Must be `true` to keep target fabric running non-disruptively.
    pub non_destructive: bool,
}

/// Validates a [`FrameReadbackRequest`] strictly for non-destructive read-only safety.
#[must_use]
pub const fn validate_frame_readback(req: &FrameReadbackRequest) -> bool {
    req.read_only
        && req.non_destructive
        && req.frame_addr != u32::MAX
        && req.byte_len >= 4
        && req.byte_len <= MAX_FRAME_READBACK_BYTES
        && req.byte_len.is_multiple_of(4)
        && req
            .frame_addr
            .checked_add((req.byte_len / 4) as u32)
            .is_some()
}
