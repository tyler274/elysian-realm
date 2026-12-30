//! Adapter bridging `elysian-vmm-faultblk::FaultBlkDevice` into
//! `elysian-vmm-nvme::BlockBackend`.

use elysian_vmm_faultblk::{BlockDevice, FaultBlkDevice, FaultBlkError, SECTOR_SIZE};
use elysian_vmm_nvme::{BlockBackend, BlockError};

/// Maps a [`FaultBlkError`] onto the corresponding [`BlockError`] without panicking.
#[must_use]
pub const fn map_faultblk_error(err: FaultBlkError) -> BlockError {
    match err {
        FaultBlkError::UnalignedLength => BlockError::Unaligned,
        FaultBlkError::OutOfBounds => BlockError::OutOfBounds,
        FaultBlkError::DeviceUnavailable | FaultBlkError::PowerCutTriggered => BlockError::Detached,
        FaultBlkError::InjectedIoError { .. } | FaultBlkError::TornWrite { .. } => {
            BlockError::FaultInjected
        }
        FaultBlkError::InvalidTornPrefix | FaultBlkError::TooManyRules | FaultBlkError::Lab(_) => {
            BlockError::Io
        }
    }
}

/// Composes [`FaultBlkDevice`] as the backing store for `elysian_vmm_nvme::NvmeController`.
pub struct FaultBlkBackendAdapter {
    inner: FaultBlkDevice,
    discard_count: u64,
}

impl core::fmt::Debug for FaultBlkBackendAdapter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (phase, io_errs, torn) = self.inner.state_snapshot();
        f.debug_struct("FaultBlkBackendAdapter")
            .field("phase", &phase)
            .field("io_errs", &io_errs)
            .field("torn_writes", &torn)
            .field("discard_count", &self.discard_count)
            .finish()
    }
}

impl FaultBlkBackendAdapter {
    /// Wraps a [`FaultBlkDevice`] as an NVMe [`BlockBackend`].
    #[must_use]
    pub const fn new(inner: FaultBlkDevice) -> Self {
        Self {
            inner,
            discard_count: 0,
        }
    }

    /// Borrows the underlying [`FaultBlkDevice`].
    #[must_use]
    pub const fn inner(&self) -> &FaultBlkDevice {
        &self.inner
    }

    /// Mutably borrows the underlying [`FaultBlkDevice`].
    pub const fn inner_mut(&mut self) -> &mut FaultBlkDevice {
        &mut self.inner
    }

    /// Number of successful NVMe DSM discard requests processed.
    #[must_use]
    pub const fn discard_count(&self) -> u64 {
        self.discard_count
    }

    /// Triggers a simulated hard power-cut rollback to the last durable snapshot.
    pub fn trigger_power_cut(&mut self) -> Result<(), FaultBlkError> {
        self.inner.inject_power_cut()
    }

    /// Restarts the fault injector after a simulated power-cut rollback.
    pub fn reboot_after_cut(&mut self) -> Result<u32, FaultBlkError> {
        self.inner.reboot_after_cut()
    }
}

impl BlockBackend for FaultBlkBackendAdapter {
    fn capacity_sectors(&self) -> u64 {
        self.inner.capacity_sectors()
    }

    fn sector_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    fn read_at(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.inner
            .read_sectors(lba, buf)
            .map_err(map_faultblk_error)
    }

    fn write_at(&mut self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        self.inner
            .write_sectors(lba, buf)
            .map_err(map_faultblk_error)
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        self.inner.flush().map_err(map_faultblk_error)
    }

    fn discard(&mut self, lba: u64, num_sectors: u32) -> Result<(), BlockError> {
        let cap = self.inner.capacity_sectors();
        let end = lba
            .checked_add(num_sectors as u64)
            .ok_or(BlockError::OutOfBounds)?;
        if end > cap {
            return Err(BlockError::OutOfBounds);
        }
        let (phase, _, _) = self.inner.state_snapshot();
        if phase != elysian_vmm_faultblk::FaultBlkPhase::Active {
            return Err(BlockError::Detached);
        }
        self.discard_count = self.discard_count.saturating_add(1);
        Ok(())
    }
}
