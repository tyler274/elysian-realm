//! Guest physical memory abstraction and strict PRP / SGL DMA parsers.

use alloc::vec;
use alloc::vec::Vec;

use crate::controller::NvmeError;
use crate::regs::{
    MAX_PRP_LIST_HOPS, MAX_PRPS_PER_CMD, MAX_SGL_DESCS, MAX_TRANSFER_BYTES, PAGE_SIZE,
};

/// Size of a single PRP list entry in bytes (`u64`).
pub const PRP_ENTRY_BYTES: usize = 8;
/// Size of a single SGL descriptor in bytes (16 bytes).
pub const SGL_DESC_BYTES: usize = 16;

/// Contiguous validated guest physical memory region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaRegion {
    /// Guest physical start address.
    pub addr: u64,
    /// Length in bytes (`> 0`).
    pub len: usize,
}

/// Abstract guest physical memory accessor.
pub trait GuestMemory {
    /// Total addressable guest physical memory size in bytes.
    fn len(&self) -> u64;

    /// Returns `true` when guest memory has zero length.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads `dst.len()` bytes starting at guest physical address `addr`.
    fn read(&self, addr: u64, dst: &mut [u8]) -> Result<(), NvmeError>;

    /// Writes `src.len()` bytes starting at guest physical address `addr`.
    fn write(&mut self, addr: u64, src: &[u8]) -> Result<(), NvmeError>;
}

/// Pure-safe in-memory [`GuestMemory`] implementation for tests, Miri, and Kani.
#[derive(Debug, Clone)]
pub struct VecGuestMemory {
    bytes: Vec<u8>,
}

impl VecGuestMemory {
    /// Allocates zero-filled guest memory of `size` bytes.
    #[must_use]
    pub fn new(size: usize) -> Self {
        Self {
            bytes: vec![0u8; size],
        }
    }

    /// Returns an immutable slice over the backing memory.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns a mutable slice over the backing memory.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    fn checked_range(&self, addr: u64, len: usize) -> Result<(usize, usize), NvmeError> {
        let start = usize::try_from(addr).map_err(|_| NvmeError::DmaOutOfBounds)?;
        let end = start.checked_add(len).ok_or(NvmeError::DmaOverflow)?;
        if end > self.bytes.len() {
            return Err(NvmeError::DmaOutOfBounds);
        }
        Ok((start, end))
    }
}

impl GuestMemory for VecGuestMemory {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read(&self, addr: u64, dst: &mut [u8]) -> Result<(), NvmeError> {
        let (start, end) = self.checked_range(addr, dst.len())?;
        dst.copy_from_slice(&self.bytes[start..end]);
        Ok(())
    }

    fn write(&mut self, addr: u64, src: &[u8]) -> Result<(), NvmeError> {
        let (start, end) = self.checked_range(addr, src.len())?;
        self.bytes[start..end].copy_from_slice(src);
        Ok(())
    }
}

/// Validates a single guest region against `guest_len` with overflow checks.
pub const fn validate_region(addr: u64, len: usize, guest_len: u64) -> Option<DmaRegion> {
    if len == 0 {
        return None;
    }
    let Some(end) = addr.checked_add(len as u64) else {
        return None;
    };
    if end > guest_len {
        return None;
    }
    Some(DmaRegion { addr, len })
}

/// Expands NVMe 2.0 `PRP1` / `PRP2` (and optional chained PRP list) into validated regions.
///
/// Rules enforced:
/// - `total_len` must be in `1..=MAX_TRANSFER_BYTES`.
/// - `prp1` may carry a non-zero page offset; its first segment ends at the page boundary.
/// - If data spans more than one page, `prp2` is used directly for a 2-page transfer or as an
///   8-byte-aligned PRP-list page address for `>= 3` pages.
/// - Every subsequent data page address must be non-zero and `PAGE_SIZE`-aligned.
/// - Chained PRP lists are bounded by [`MAX_PRP_LIST_HOPS`] and total segments by
///   [`MAX_PRPS_PER_CMD`]; cycles and overflows fail closed.
pub fn resolve_prp_regions<M: GuestMemory>(
    mem: &M,
    prp1: u64,
    prp2: u64,
    total_len: usize,
) -> Result<Vec<DmaRegion>, NvmeError> {
    if total_len == 0 || total_len > MAX_TRANSFER_BYTES {
        return Err(NvmeError::InvalidDmaLength);
    }
    if prp1 == 0 {
        return Err(NvmeError::InvalidPrp);
    }
    let guest_len = mem.len();
    let page = PAGE_SIZE as usize;
    let first_offset = (prp1 & (PAGE_SIZE - 1)) as usize;
    let first_cap = page - first_offset;
    let first_len = total_len.min(first_cap);
    let mut regions = Vec::new();
    regions.push(validate_region(prp1, first_len, guest_len).ok_or(NvmeError::DmaOutOfBounds)?);
    let mut remaining = total_len - first_len;
    if remaining == 0 {
        return Ok(regions);
    }

    if remaining <= page {
        if prp2 == 0 || (prp2 & (PAGE_SIZE - 1)) != 0 {
            return Err(NvmeError::InvalidPrp);
        }
        regions.push(validate_region(prp2, remaining, guest_len).ok_or(NvmeError::DmaOutOfBounds)?);
        return Ok(regions);
    }

    // Multi-page transfer: prp2 points to a PRP list (8-byte aligned, within a single page).
    if prp2 == 0 || (prp2 & 0x7) != 0 {
        return Err(NvmeError::InvalidPrp);
    }
    let mut list_addr = prp2;
    let mut visited_lists: Vec<u64> = Vec::new();
    let mut hops = 0usize;

    while remaining > 0 {
        if hops >= MAX_PRP_LIST_HOPS {
            return Err(NvmeError::DmaLimitExceeded);
        }
        if visited_lists.contains(&list_addr) {
            return Err(NvmeError::InvalidPrp);
        }
        visited_lists.push(list_addr);
        hops += 1;

        let list_offset = (list_addr & (PAGE_SIZE - 1)) as usize;
        let bytes_left_in_page = page - list_offset;
        let entries_in_page = bytes_left_in_page / PRP_ENTRY_BYTES;
        if entries_in_page == 0 {
            return Err(NvmeError::InvalidPrp);
        }

        let mut chained = false;
        for idx in 0..entries_in_page {
            if remaining == 0 {
                break;
            }
            let entry_addr = list_addr
                .checked_add((idx as u64) * (PRP_ENTRY_BYTES as u64))
                .ok_or(NvmeError::DmaOverflow)?;
            let mut raw = [0u8; PRP_ENTRY_BYTES];
            mem.read(entry_addr, &mut raw)?;
            let ptr = u64::from_le_bytes(raw);

            let is_last_entry = idx + 1 == entries_in_page;
            if is_last_entry && remaining > page {
                if ptr == 0 || (ptr & (PAGE_SIZE - 1)) != 0 {
                    return Err(NvmeError::InvalidPrp);
                }
                list_addr = ptr;
                chained = true;
                break;
            }

            if regions.len() >= MAX_PRPS_PER_CMD {
                return Err(NvmeError::DmaLimitExceeded);
            }
            if ptr == 0 || (ptr & (PAGE_SIZE - 1)) != 0 {
                return Err(NvmeError::InvalidPrp);
            }
            let chunk = remaining.min(page);
            regions.push(validate_region(ptr, chunk, guest_len).ok_or(NvmeError::DmaOutOfBounds)?);
            remaining -= chunk;
        }

        if remaining > 0 && !chained {
            return Err(NvmeError::InvalidPrp);
        }
    }

    Ok(regions)
}

/// NVMe 2.0 SGL descriptor type nibble (bits 7:4 of byte 15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SglType {
    /// Data Block descriptor (`0x0`).
    DataBlock,
    /// Bit Bucket descriptor (`0x1`), valid for reads (discard data).
    BitBucket,
    /// Segment descriptor (`0x2`) pointing to next SGL descriptor list.
    Segment,
    /// Last Segment descriptor (`0x3`) pointing to final SGL descriptor list.
    LastSegment,
}

/// Decoded 16-byte NVMe 2.0 SGL descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SglDescriptor {
    /// Guest physical address (or ignored for bit-bucket descriptors).
    pub addr: u64,
    /// Byte length (`u32`).
    pub length: u32,
    /// Descriptor type.
    pub sgl_type: SglType,
    /// Descriptor subtype nibble (bits 3:0 of byte 15; must be `0x0` for address-based descriptors).
    pub subtype: u8,
}

impl SglDescriptor {
    /// Decodes a 16-byte little-endian SGL descriptor, rejecting reserved types and subtypes.
    pub fn decode(raw: &[u8; SGL_DESC_BYTES]) -> Result<Self, NvmeError> {
        let addr = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let length = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let ident = raw[15];
        let subtype = ident & 0x0F;
        let ty = match (ident >> 4) & 0x0F {
            0x0 => SglType::DataBlock,
            0x1 => SglType::BitBucket,
            0x2 => SglType::Segment,
            0x3 => SglType::LastSegment,
            _ => return Err(NvmeError::InvalidSgl),
        };
        if subtype != 0 {
            return Err(NvmeError::InvalidSgl);
        }
        Ok(Self {
            addr,
            length,
            sgl_type: ty,
            subtype,
        })
    }

    /// Encodes this descriptor into 16 little-endian bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; SGL_DESC_BYTES] {
        let mut out = [0u8; SGL_DESC_BYTES];
        out[0..8].copy_from_slice(&self.addr.to_le_bytes());
        out[8..12].copy_from_slice(&self.length.to_le_bytes());
        let ty_nibble = match self.sgl_type {
            SglType::DataBlock => 0x0u8,
            SglType::BitBucket => 0x1u8,
            SglType::Segment => 0x2u8,
            SglType::LastSegment => 0x3u8,
        };
        out[15] = (ty_nibble << 4) | (self.subtype & 0x0F);
        out
    }
}

/// Resolves an NVMe 2.0 SGL descriptor chain into validated guest memory regions.
///
/// Enforces:
/// - `total_len` in `1..=MAX_TRANSFER_BYTES`.
/// - Total descriptor count `<= MAX_SGL_DESCS`.
/// - Exact byte-sum match against `total_len` (no truncation or overflow).
/// - Every `DataBlock` lies strictly within `mem.len()`.
/// - `BitBucket` is only allowed when `allow_bit_bucket` is `true` (e.g. `Read` commands).
/// - Rejects cycles, misaligned segment lists, and non-multiple-of-16 segment lengths.
pub fn resolve_sgl_regions<M: GuestMemory>(
    mem: &M,
    root: SglDescriptor,
    total_len: usize,
    allow_bit_bucket: bool,
) -> Result<Vec<(Option<DmaRegion>, usize)>, NvmeError> {
    if total_len == 0 || total_len > MAX_TRANSFER_BYTES {
        return Err(NvmeError::InvalidDmaLength);
    }
    let guest_len = mem.len();
    let mut regions = Vec::new();
    let mut accumulated = 0usize;
    let mut visited_segments: Vec<u64> = Vec::new();
    let mut seen = 0usize;
    let mut pending = vec![root];

    while let Some(desc) = pending.pop() {
        seen += 1;
        if seen > MAX_SGL_DESCS {
            return Err(NvmeError::DmaLimitExceeded);
        }
        match desc.sgl_type {
            SglType::DataBlock => {
                let len = desc.length as usize;
                if len == 0 {
                    continue;
                }
                let next_total = accumulated.checked_add(len).ok_or(NvmeError::DmaOverflow)?;
                if next_total > total_len {
                    return Err(NvmeError::InvalidDmaLength);
                }
                let region =
                    validate_region(desc.addr, len, guest_len).ok_or(NvmeError::DmaOutOfBounds)?;
                regions.push((Some(region), len));
                accumulated = next_total;
            }
            SglType::BitBucket => {
                if !allow_bit_bucket {
                    return Err(NvmeError::InvalidSgl);
                }
                let len = desc.length as usize;
                if len == 0 {
                    continue;
                }
                let next_total = accumulated.checked_add(len).ok_or(NvmeError::DmaOverflow)?;
                if next_total > total_len {
                    return Err(NvmeError::InvalidDmaLength);
                }
                regions.push((None, len));
                accumulated = next_total;
            }
            SglType::Segment | SglType::LastSegment => {
                let seg_len = desc.length as usize;
                if seg_len == 0 || !seg_len.is_multiple_of(SGL_DESC_BYTES) {
                    return Err(NvmeError::InvalidSgl);
                }
                if (desc.addr & 0x7) != 0 {
                    return Err(NvmeError::InvalidSgl);
                }
                if visited_segments.contains(&desc.addr) {
                    return Err(NvmeError::InvalidSgl);
                }
                validate_region(desc.addr, seg_len, guest_len).ok_or(NvmeError::DmaOutOfBounds)?;
                visited_segments.push(desc.addr);

                let count = seg_len / SGL_DESC_BYTES;
                if count > MAX_SGL_DESCS {
                    return Err(NvmeError::DmaLimitExceeded);
                }
                let mut entries = Vec::with_capacity(count);
                for i in 0..count {
                    let entry_addr = desc
                        .addr
                        .checked_add((i as u64) * (SGL_DESC_BYTES as u64))
                        .ok_or(NvmeError::DmaOverflow)?;
                    let mut raw = [0u8; SGL_DESC_BYTES];
                    mem.read(entry_addr, &mut raw)?;
                    let child = SglDescriptor::decode(&raw)?;
                    if desc.sgl_type == SglType::LastSegment
                        && matches!(child.sgl_type, SglType::Segment | SglType::LastSegment)
                    {
                        return Err(NvmeError::InvalidSgl);
                    }
                    entries.push(child);
                }
                // Push in reverse so stack pops descriptors in original wire order.
                for child in entries.into_iter().rev() {
                    pending.push(child);
                }
            }
        }
    }

    if accumulated != total_len {
        return Err(NvmeError::InvalidDmaLength);
    }
    Ok(regions)
}

/// Validates a non-overflowing byte sum for a slice of SGL descriptors (pure helper for proofs).
#[must_use]
pub fn checked_sgl_total(lengths: &[u32]) -> Option<u64> {
    let mut sum = 0u64;
    for &len in lengths {
        sum = sum.checked_add(len as u64)?;
    }
    Some(sum)
}
