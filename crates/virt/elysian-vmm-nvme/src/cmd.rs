//! NVMe 2.0 64-byte SQE decoder, 16-byte CQE encoder, opcodes, status codes, and DSM ranges.

use crate::controller::NvmeError;
use crate::regs::{CQE_SIZE, MAX_DSM_RANGES, SQE_SIZE};

/// Admin opcode: Delete I/O Submission Queue.
pub const ADMIN_DELETE_IO_SQ: u8 = 0x00;
/// Admin opcode: Create I/O Submission Queue.
pub const ADMIN_CREATE_IO_SQ: u8 = 0x01;
/// Admin opcode: Delete I/O Completion Queue.
pub const ADMIN_DELETE_IO_CQ: u8 = 0x04;
/// Admin opcode: Create I/O Completion Queue.
pub const ADMIN_CREATE_IO_CQ: u8 = 0x05;
/// Admin opcode: Identify.
pub const ADMIN_IDENTIFY: u8 = 0x06;
/// Admin opcode: Set Features.
pub const ADMIN_SET_FEATURES: u8 = 0x09;
/// Admin opcode: Get Features.
pub const ADMIN_GET_FEATURES: u8 = 0x0A;

/// NVM I/O opcode: Flush.
pub const IO_FLUSH: u8 = 0x00;
/// NVM I/O opcode: Write.
pub const IO_WRITE: u8 = 0x01;
/// NVM I/O opcode: Read.
pub const IO_READ: u8 = 0x02;
/// NVM I/O opcode: Dataset Management (`DSM` / Deallocate).
pub const IO_DSM: u8 = 0x09;

/// Feature Identifier: Number of Queues.
pub const FEAT_NUMBER_OF_QUEUES: u8 = 0x07;

/// Identify CNS: Namespace data structure.
pub const CNS_NAMESPACE: u8 = 0x00;
/// Identify CNS: Controller data structure.
pub const CNS_CONTROLLER: u8 = 0x01;
/// Identify CNS: Active Namespace ID list.
pub const CNS_ACTIVE_NS_LIST: u8 = 0x02;

/// Status Code Type: Generic Command Status.
pub const SCT_GENERIC: u8 = 0x0;
/// Status Code Type: Command Specific Status.
pub const SCT_CMD_SPECIFIC: u8 = 0x1;

/// Generic status: Successful Completion.
pub const SC_SUCCESS: u8 = 0x00;
/// Generic status: Invalid Command Opcode.
pub const SC_INVALID_OPCODE: u8 = 0x01;
/// Generic status: Invalid Field in Command.
pub const SC_INVALID_FIELD: u8 = 0x02;
/// Generic status: Data Transfer Error.
pub const SC_DATA_TRANSFER_ERROR: u8 = 0x04;
/// Generic status: Command Aborted due to Power Loss Notification.
pub const SC_ABORTED_POWER_LOSS: u8 = 0x05;
/// Generic status: Internal Error.
pub const SC_INTERNAL_ERROR: u8 = 0x06;
/// Generic status: Data SGL Length Invalid.
pub const SC_SGL_INVALID_LENGTH: u8 = 0x0D;
/// Generic status: LBA Out of Range.
pub const SC_LBA_OUT_OF_RANGE: u8 = 0x80;

/// Command-specific status: Invalid Queue Identifier.
pub const SC_INVALID_QUEUE_ID: u8 = 0x01;
/// Command-specific status: Invalid Queue Size.
pub const SC_INVALID_QUEUE_SIZE: u8 = 0x02;

/// Data pointer format: PRP (`PSDT = 0`).
pub const PSDT_PRP: u8 = 0;
/// Data pointer format: SGL for data block, contiguous (`PSDT = 1`).
pub const PSDT_SGL_DATA: u8 = 1;

/// DSM Attribute bit: Deallocate (`AD`).
pub const DSM_ATTR_DEALLOCATE: u32 = 1 << 2;

/// Size of a single DSM range definition in bytes.
pub const DSM_RANGE_BYTES: usize = 16;

/// Decoded 64-byte NVMe 2.0 Submission Queue Entry (SQE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sqe {
    /// Command opcode (byte 0).
    pub opcode: u8,
    /// Command flags (byte 1): fused bits `[1:0]`, `PSDT` bits `[7:6]`.
    pub flags: u8,
    /// Command identifier (`CID`).
    pub cid: u16,
    /// Namespace identifier (`NSID`).
    pub nsid: u32,
    /// Data pointer 1 (`PRP1` or lower 64 bits of root SGL descriptor).
    pub dptr1: u64,
    /// Data pointer 2 (`PRP2` or upper 64 bits of root SGL descriptor).
    pub dptr2: u64,
    /// Command Dword 10.
    pub cdw10: u32,
    /// Command Dword 11.
    pub cdw11: u32,
    /// Command Dword 12.
    pub cdw12: u32,
    /// Command Dword 13.
    pub cdw13: u32,
    /// Command Dword 14.
    pub cdw14: u32,
    /// Command Dword 15.
    pub cdw15: u32,
}

impl Sqe {
    /// Decodes a 64-byte little-endian SQE.
    #[must_use]
    pub fn decode(raw: &[u8; SQE_SIZE]) -> Self {
        let u32_at = |off: usize| -> u32 {
            u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
        };
        let u64_at = |off: usize| -> u64 {
            u64::from_le_bytes([
                raw[off],
                raw[off + 1],
                raw[off + 2],
                raw[off + 3],
                raw[off + 4],
                raw[off + 5],
                raw[off + 6],
                raw[off + 7],
            ])
        };
        Self {
            opcode: raw[0],
            flags: raw[1],
            cid: u16::from_le_bytes([raw[2], raw[3]]),
            nsid: u32_at(4),
            dptr1: u64_at(24),
            dptr2: u64_at(32),
            cdw10: u32_at(40),
            cdw11: u32_at(44),
            cdw12: u32_at(48),
            cdw13: u32_at(52),
            cdw14: u32_at(56),
            cdw15: u32_at(60),
        }
    }

    /// Encodes this SQE into 64 little-endian bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; SQE_SIZE] {
        let mut out = [0u8; SQE_SIZE];
        out[0] = self.opcode;
        out[1] = self.flags;
        out[2..4].copy_from_slice(&self.cid.to_le_bytes());
        out[4..8].copy_from_slice(&self.nsid.to_le_bytes());
        out[24..32].copy_from_slice(&self.dptr1.to_le_bytes());
        out[32..40].copy_from_slice(&self.dptr2.to_le_bytes());
        out[40..44].copy_from_slice(&self.cdw10.to_le_bytes());
        out[44..48].copy_from_slice(&self.cdw11.to_le_bytes());
        out[48..52].copy_from_slice(&self.cdw12.to_le_bytes());
        out[52..56].copy_from_slice(&self.cdw13.to_le_bytes());
        out[56..60].copy_from_slice(&self.cdw14.to_le_bytes());
        out[60..64].copy_from_slice(&self.cdw15.to_le_bytes());
        out
    }

    /// Returns the `PSDT` field (`(flags >> 6) & 0x3`).
    #[must_use]
    pub const fn psdt(&self) -> u8 {
        (self.flags >> 6) & 0x3
    }

    /// Reconstructs the 16-byte root SGL descriptor from `(dptr1, dptr2)`.
    #[must_use]
    pub fn root_sgl_bytes(&self) -> [u8; 16] {
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&self.dptr1.to_le_bytes());
        raw[8..16].copy_from_slice(&self.dptr2.to_le_bytes());
        raw
    }

    /// Returns the starting LBA (`CDW11:CDW10`) for NVM Read/Write commands.
    #[must_use]
    pub const fn start_lba(&self) -> u64 {
        (self.cdw10 as u64) | ((self.cdw11 as u64) << 32)
    }

    /// Returns the 1-based block count (`(CDW12 & 0xFFFF) + 1`) for NVM Read/Write commands.
    #[must_use]
    pub const fn num_blocks(&self) -> u32 {
        (self.cdw12 & 0xFFFF) + 1
    }
}

/// Decoded 16-byte NVMe 2.0 Completion Queue Entry (CQE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cqe {
    /// Command-specific Dword 0 result.
    pub dw0: u32,
    /// Submission Queue Head Pointer.
    pub sq_head: u16,
    /// Submission Queue Identifier.
    pub sq_id: u16,
    /// Command Identifier echoed from SQE.
    pub cid: u16,
    /// Status Code Type (3 bits).
    pub sct: u8,
    /// Status Code (8 bits).
    pub sc: u8,
    /// Phase tag bit toggled on CQ wrap.
    pub phase: bool,
}

impl Cqe {
    /// Encodes this CQE into 16 little-endian bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; CQE_SIZE] {
        let mut out = [0u8; CQE_SIZE];
        out[0..4].copy_from_slice(&self.dw0.to_le_bytes());
        out[8..10].copy_from_slice(&self.sq_head.to_le_bytes());
        out[10..12].copy_from_slice(&self.sq_id.to_le_bytes());
        out[12..14].copy_from_slice(&self.cid.to_le_bytes());
        let phase_bit: u16 = if self.phase { 1 } else { 0 };
        let status_field: u16 =
            phase_bit | (((self.sc as u16) & 0xFF) << 1) | (((self.sct as u16) & 0x7) << 9);
        out[14..16].copy_from_slice(&status_field.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian CQE.
    #[must_use]
    pub fn decode(raw: &[u8; CQE_SIZE]) -> Self {
        let dw0 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let sq_head = u16::from_le_bytes([raw[8], raw[9]]);
        let sq_id = u16::from_le_bytes([raw[10], raw[11]]);
        let cid = u16::from_le_bytes([raw[12], raw[13]]);
        let status_field = u16::from_le_bytes([raw[14], raw[15]]);
        Self {
            dw0,
            sq_head,
            sq_id,
            cid,
            phase: (status_field & 1) != 0,
            sc: ((status_field >> 1) & 0xFF) as u8,
            sct: ((status_field >> 9) & 0x7) as u8,
        }
    }
}

/// Decoded NVMe 2.0 Dataset Management (DSM) Range Definition (16 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DsmRange {
    /// Context attributes.
    pub context_attrs: u32,
    /// Length in logical blocks.
    pub length_blocks: u32,
    /// Starting logical block address.
    pub start_lba: u64,
}

impl DsmRange {
    /// Decodes a 16-byte DSM range definition.
    #[must_use]
    pub fn decode(raw: &[u8; DSM_RANGE_BYTES]) -> Self {
        let context_attrs = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let length_blocks = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let start_lba = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        Self {
            context_attrs,
            length_blocks,
            start_lba,
        }
    }

    /// Encodes this DSM range into 16 little-endian bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; DSM_RANGE_BYTES] {
        let mut out = [0u8; DSM_RANGE_BYTES];
        out[0..4].copy_from_slice(&self.context_attrs.to_le_bytes());
        out[4..8].copy_from_slice(&self.length_blocks.to_le_bytes());
        out[8..16].copy_from_slice(&self.start_lba.to_le_bytes());
        out
    }

    /// Validates that `[start_lba, start_lba + length_blocks)` does not overflow or exceed `capacity`.
    #[must_use]
    pub const fn validate_bounds(&self, capacity_sectors: u64) -> bool {
        let Some(end) = self.start_lba.checked_add(self.length_blocks as u64) else {
            return false;
        };
        end <= capacity_sectors
    }
}

/// Validates that `num_ranges` (`1..=MAX_DSM_RANGES`) is within the DSM cap.
pub const fn validate_dsm_range_count(cdw10: u32) -> Result<usize, NvmeError> {
    let count = (cdw10 & 0xFF) as usize + 1;
    if count > MAX_DSM_RANGES {
        return Err(NvmeError::InvalidField);
    }
    Ok(count)
}
