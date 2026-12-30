//! Pluggable block storage trait compatible with fault-injection wrappers.

use alloc::vec;
use alloc::vec::Vec;

use crate::regs::SECTOR_SIZE;

/// Errors returned by a [`BlockBackend`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockError {
    /// Generic I/O failure (`EIO`).
    Io,
    /// Requested LBA range exceeds device capacity.
    OutOfBounds,
    /// Write or discard attempted against a read-only backend.
    ReadOnly,
    /// Buffer length is not a multiple of the backend sector size.
    Unaligned,
    /// Deterministic fault injected by a fault wrapper (e.g. `elysian-vmm-faultblk`).
    FaultInjected,
    /// Backend has been detached after surprise removal.
    Detached,
}

/// Abstract block device backend consumed by [`crate::NvmeController`].
///
/// Designed to compose directly with `elysian-vmm-faultblk` or any other
/// deterministic fault injector without requiring `unsafe` or C dependencies.
pub trait BlockBackend {
    /// Total addressable capacity in logical sectors.
    fn capacity_sectors(&self) -> u64;

    /// Logical sector size in bytes (typically `512`).
    fn sector_size(&self) -> u32 {
        SECTOR_SIZE
    }

    /// Reads `buf.len()` bytes starting at `lba` into `buf`.
    fn read_at(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError>;

    /// Writes `buf.len()` bytes starting at `lba` from `buf`.
    fn write_at(&mut self, lba: u64, buf: &[u8]) -> Result<(), BlockError>;

    /// Flushes volatile write caches to stable storage.
    fn flush(&mut self) -> Result<(), BlockError>;

    /// Deallocates (discards) `num_sectors` starting at `lba`.
    fn discard(&mut self, lba: u64, num_sectors: u32) -> Result<(), BlockError>;
}

/// Pure-safe in-memory [`BlockBackend`] for unit tests, Miri, and Kani.
#[derive(Debug, Clone)]
pub struct MemBlockBackend {
    data: Vec<u8>,
    sector_size: u32,
    read_only: bool,
    flush_count: u64,
    discard_count: u64,
}

impl MemBlockBackend {
    /// Creates a zero-filled in-memory backend with `sectors` sectors of `SECTOR_SIZE` bytes.
    #[must_use]
    pub fn new(sectors: u64) -> Self {
        let len = (sectors as usize).saturating_mul(SECTOR_SIZE as usize);
        Self {
            data: vec![0u8; len],
            sector_size: SECTOR_SIZE,
            read_only: false,
            flush_count: 0,
            discard_count: 0,
        }
    }

    /// Creates a read-only in-memory backend backed by `data`.
    #[must_use]
    pub fn from_bytes_read_only(data: Vec<u8>) -> Self {
        Self {
            data,
            sector_size: SECTOR_SIZE,
            read_only: true,
            flush_count: 0,
            discard_count: 0,
        }
    }

    /// Sets whether writes and discards are rejected with [`BlockError::ReadOnly`].
    pub fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    /// Returns the number of completed [`BlockBackend::flush`] calls.
    #[must_use]
    pub const fn flush_count(&self) -> u64 {
        self.flush_count
    }

    /// Returns the number of completed [`BlockBackend::discard`] calls.
    #[must_use]
    pub const fn discard_count(&self) -> u64 {
        self.discard_count
    }

    /// Returns an immutable slice over the backing bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    fn byte_range(&self, lba: u64, byte_len: usize) -> Result<(usize, usize), BlockError> {
        let ss = self.sector_size as usize;
        if ss == 0 || !byte_len.is_multiple_of(ss) {
            return Err(BlockError::Unaligned);
        }
        let start = lba
            .checked_mul(self.sector_size as u64)
            .ok_or(BlockError::OutOfBounds)?;
        let end = start
            .checked_add(byte_len as u64)
            .ok_or(BlockError::OutOfBounds)?;
        if end > self.data.len() as u64 {
            return Err(BlockError::OutOfBounds);
        }
        let start_usize = usize::try_from(start).map_err(|_| BlockError::OutOfBounds)?;
        let end_usize = usize::try_from(end).map_err(|_| BlockError::OutOfBounds)?;
        Ok((start_usize, end_usize))
    }
}

impl BlockBackend for MemBlockBackend {
    fn capacity_sectors(&self) -> u64 {
        if self.sector_size == 0 {
            0
        } else {
            (self.data.len() as u64) / (self.sector_size as u64)
        }
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn read_at(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        let (start, end) = self.byte_range(lba, buf.len())?;
        buf.copy_from_slice(&self.data[start..end]);
        Ok(())
    }

    fn write_at(&mut self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        if self.read_only {
            return Err(BlockError::ReadOnly);
        }
        let (start, end) = self.byte_range(lba, buf.len())?;
        self.data[start..end].copy_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        self.flush_count = self.flush_count.saturating_add(1);
        Ok(())
    }

    fn discard(&mut self, lba: u64, num_sectors: u32) -> Result<(), BlockError> {
        if self.read_only {
            return Err(BlockError::ReadOnly);
        }
        let bytes = (num_sectors as u64)
            .checked_mul(self.sector_size as u64)
            .ok_or(BlockError::OutOfBounds)?;
        let byte_len = usize::try_from(bytes).map_err(|_| BlockError::OutOfBounds)?;
        let (start, end) = self.byte_range(lba, byte_len)?;
        self.data[start..end].fill(0);
        self.discard_count = self.discard_count.saturating_add(1);
        Ok(())
    }
}
