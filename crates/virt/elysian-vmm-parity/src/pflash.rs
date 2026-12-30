//! SMM `pflash` tamper-resistance policy and state machine.

/// Maximum UEFI `pflash` size supported by the model (4 MiB).
pub const MAX_PFLASH_BYTES: usize = 4 * 1024 * 1024;
/// Erase/protection sector granularity in bytes.
pub const PFLASH_SECTOR_BYTES: usize = 4096;

/// Lock mode governing writes to `pflash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashLockMode {
    /// Writable by both SMM and non-SMM firmware (bring-up only).
    Unlocked,
    /// Writes allowed only while the caller executes in SMM context.
    SmmOnly,
    /// Absorbing permanent lock-down; refuses all writes including SMM.
    LockedDown,
}

/// Pure policy check deciding whether a `pflash` write is authorized.
#[must_use]
pub const fn pflash_write_permitted(mode: FlashLockMode, in_smm: bool, read_only: bool) -> bool {
    if read_only {
        return false;
    }
    match mode {
        FlashLockMode::Unlocked => true,
        FlashLockMode::SmmOnly => in_smm,
        FlashLockMode::LockedDown => false,
    }
}

/// Errors produced by [`PflashController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PflashError {
    /// Attempted write when `pflash` is read-only, locked down, or outside SMM.
    WriteDenied,
    /// Offset or length exceeded flash bounds or overflowed.
    OutOfBounds,
    /// Write was not aligned to [`PFLASH_SECTOR_BYTES`] when sector-checked.
    Unaligned,
}

/// Pure-safe SMM `pflash` write-protection and lock-down model.
#[derive(Debug)]
pub struct PflashController {
    size_bytes: usize,
    read_only: bool,
    mode: FlashLockMode,
    writes_accepted: u64,
    writes_denied: u64,
}

impl PflashController {
    /// Creates an `SmmOnly` writable `pflash` model clamped to [`MAX_PFLASH_BYTES`].
    #[must_use]
    pub const fn new(size_bytes: usize) -> Self {
        let clamped = if size_bytes > MAX_PFLASH_BYTES {
            MAX_PFLASH_BYTES
        } else {
            size_bytes
        };
        Self {
            size_bytes: clamped,
            read_only: false,
            mode: FlashLockMode::SmmOnly,
            writes_accepted: 0,
            writes_denied: 0,
        }
    }

    /// Creates an immutable read-only code flash (`OVMF_CODE.fd` semantics).
    #[must_use]
    pub const fn read_only(size_bytes: usize) -> Self {
        let mut s = Self::new(size_bytes);
        s.read_only = true;
        s.mode = FlashLockMode::LockedDown;
        s
    }

    /// Configured flash capacity in bytes.
    #[must_use]
    pub const fn size_bytes(&self) -> usize {
        self.size_bytes
    }

    /// Current lock mode.
    #[must_use]
    pub const fn mode(&self) -> FlashLockMode {
        self.mode
    }

    /// Returns `true` when permanently locked down.
    #[must_use]
    pub const fn is_locked_down(&self) -> bool {
        matches!(self.mode, FlashLockMode::LockedDown)
    }

    /// Total authorized writes.
    #[must_use]
    pub const fn writes_accepted(&self) -> u64 {
        self.writes_accepted
    }

    /// Total denied tamper/out-of-SMM writes.
    #[must_use]
    pub const fn writes_denied(&self) -> u64 {
        self.writes_denied
    }

    /// Irreversibly transitions the flash into [`FlashLockMode::LockedDown`].
    pub const fn lock_down(&mut self) {
        self.mode = FlashLockMode::LockedDown;
    }

    /// Validates and records a write request at `[offset, offset + len)`.
    pub fn write(&mut self, offset: usize, len: usize, in_smm: bool) -> Result<(), PflashError> {
        if !pflash_write_permitted(self.mode, in_smm, self.read_only) {
            self.writes_denied = self.writes_denied.saturating_add(1);
            return Err(PflashError::WriteDenied);
        }
        if len == 0 {
            self.writes_denied = self.writes_denied.saturating_add(1);
            return Err(PflashError::OutOfBounds);
        }
        let Some(end) = offset.checked_add(len) else {
            self.writes_denied = self.writes_denied.saturating_add(1);
            return Err(PflashError::OutOfBounds);
        };
        if end > self.size_bytes {
            self.writes_denied = self.writes_denied.saturating_add(1);
            return Err(PflashError::OutOfBounds);
        }
        if !offset.is_multiple_of(PFLASH_SECTOR_BYTES) {
            self.writes_denied = self.writes_denied.saturating_add(1);
            return Err(PflashError::Unaligned);
        }
        self.writes_accepted = self.writes_accepted.saturating_add(1);
        Ok(())
    }
}
