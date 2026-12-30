//! Single-word atomic VMM lifecycle state machine (`core`/`loom` compatible).
//!
//! Bit layout of the 64-bit state word:
//! - bits `0..3`: [`VmmPhase`] (`0=Created, 1=Configured, 2=Running, 3=Stopping, 4=Stopped, 5=Detached`)
//! - bit `3`: `NVME_HOT_UNPLUGGED_BIT`
//! - bit `4`: `MMIO_POISONED_BIT`
//! - bits `8..16`: saturating RPC authentication failure counter (capped at [`MAX_AUTH_FAILURES`])
//! - bits `16..48`: monotonic transition epoch

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Bit indicating the virtual NVMe controller has been hot-unplugged or surprise-pulled.
pub const NVME_HOT_UNPLUGGED_BIT: u64 = 1 << 3;
/// Bit indicating BAR0 MMIO poison (`0xFFFF_FFFF`) is currently active.
pub const MMIO_POISONED_BIT: u64 = 1 << 4;
/// Bitmask covering the 3-bit [`VmmPhase`] field.
pub const PHASE_MASK: u64 = 0x7;
/// Bit shift of the saturating RPC auth-failure counter.
pub const AUTH_FAIL_SHIFT: u32 = 8;
/// Bitmask covering the 8-bit RPC auth-failure counter.
pub const AUTH_FAIL_MASK: u64 = 0xFF << AUTH_FAIL_SHIFT;
/// Bit shift of the 32-bit monotonic epoch counter.
pub const EPOCH_SHIFT: u32 = 16;
/// Maximum allowed consecutive RPC authentication failures before lockout.
pub const MAX_AUTH_FAILURES: u8 = 8;

/// Coarse lifecycle phase of an `elysian-vmm` instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum VmmPhase {
    /// Initial unconfigured instance.
    Created = 0,
    /// Configuration validated and devices wired.
    Configured = 1,
    /// Guest execution active and RPC triggers accepted.
    Running = 2,
    /// Graceful shutdown in progress.
    Stopping = 3,
    /// Cleanly stopped.
    Stopped = 4,
    /// Absorbing surprise-pull / hot-unplug detached state.
    Detached = 5,
}

impl VmmPhase {
    /// Decodes a raw 3-bit phase value, failing closed to [`Self::Detached`] on reserved bits.
    #[must_use]
    pub const fn from_bits(bits: u64) -> Self {
        match bits & PHASE_MASK {
            0 => Self::Created,
            1 => Self::Configured,
            2 => Self::Running,
            3 => Self::Stopping,
            4 => Self::Stopped,
            _ => Self::Detached,
        }
    }

    /// Canonical lowercase label for status output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Configured => "configured",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Detached => "detached",
        }
    }
}

/// Decoded snapshot of [`AtomicVmmState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmmStateSnapshot {
    /// Current lifecycle phase.
    pub phase: VmmPhase,
    /// Whether the NVMe controller has been hot-unplugged or surprise-pulled.
    pub nvme_hot_unplugged: bool,
    /// Whether BAR0 MMIO poison is active.
    pub mmio_poisoned: bool,
    /// Consecutive failed RPC auth attempts (`<= MAX_AUTH_FAILURES`).
    pub auth_failures: u8,
    /// Monotonic transition epoch.
    pub epoch: u32,
}

impl VmmStateSnapshot {
    /// Decodes a raw 64-bit state word.
    #[must_use]
    pub const fn from_word(word: u64) -> Self {
        let phase = VmmPhase::from_bits(word & PHASE_MASK);
        let nvme_hot_unplugged = (word & NVME_HOT_UNPLUGGED_BIT) != 0;
        let mmio_poisoned = (word & MMIO_POISONED_BIT) != 0;
        let auth_failures = ((word & AUTH_FAIL_MASK) >> AUTH_FAIL_SHIFT) as u8;
        let epoch = (word >> EPOCH_SHIFT) as u32;
        Self {
            phase,
            nvme_hot_unplugged,
            mmio_poisoned,
            auth_failures,
            epoch,
        }
    }

    /// Returns `true` when RPC authentication is locked out.
    #[must_use]
    pub const fn is_auth_locked(self) -> bool {
        self.auth_failures >= MAX_AUTH_FAILURES
    }
}

const fn pack_word(
    phase: VmmPhase,
    hot_unplugged: bool,
    poisoned: bool,
    auth_failures: u8,
    epoch: u32,
) -> u64 {
    (phase as u64)
        | if hot_unplugged {
            NVME_HOT_UNPLUGGED_BIT
        } else {
            0
        }
        | if poisoned { MMIO_POISONED_BIT } else { 0 }
        | ((auth_failures as u64) << AUTH_FAIL_SHIFT)
        | ((epoch as u64) << EPOCH_SHIFT)
}

/// Lock-free single-word atomic VMM state machine.
pub struct AtomicVmmState {
    word: AtomicU64,
}

impl Default for AtomicVmmState {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicVmmState {
    /// Creates a new state machine in [`VmmPhase::Created`], epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a new state machine in [`VmmPhase::Created`], epoch `0`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Loads the current decoded snapshot with `Acquire` ordering.
    #[must_use]
    pub fn snapshot(&self) -> VmmStateSnapshot {
        VmmStateSnapshot::from_word(self.word.load(Ordering::Acquire))
    }

    fn cas_update<F>(&self, mut f: F) -> Result<VmmStateSnapshot, VmmStateSnapshot>
    where
        F: FnMut(VmmStateSnapshot) -> Option<VmmStateSnapshot>,
    {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let snap = VmmStateSnapshot::from_word(cur);
            let Some(next) = f(snap) else {
                return Err(snap);
            };
            let next_word = pack_word(
                next.phase,
                next.nvme_hot_unplugged,
                next.mmio_poisoned,
                next.auth_failures,
                next.epoch,
            );
            match self.word.compare_exchange_weak(
                cur,
                next_word,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Transitions `Created -> Configured`.
    pub fn mark_configured(&self) -> Result<VmmStateSnapshot, VmmStateSnapshot> {
        self.cas_update(|s| {
            if s.phase != VmmPhase::Created {
                return None;
            }
            Some(VmmStateSnapshot {
                phase: VmmPhase::Configured,
                epoch: s.epoch.saturating_add(1),
                ..s
            })
        })
    }

    /// Transitions `Configured -> Running`.
    pub fn mark_running(&self) -> Result<VmmStateSnapshot, VmmStateSnapshot> {
        self.cas_update(|s| {
            if s.phase != VmmPhase::Configured {
                return None;
            }
            Some(VmmStateSnapshot {
                phase: VmmPhase::Running,
                epoch: s.epoch.saturating_add(1),
                ..s
            })
        })
    }

    /// Sets the `MMIO_POISONED_BIT` while keeping `Detached` absorbing.
    pub fn set_poisoned(&self, poisoned: bool) -> Result<VmmStateSnapshot, VmmStateSnapshot> {
        self.cas_update(|s| {
            if !poisoned && s.phase == VmmPhase::Detached {
                return None;
            }
            Some(VmmStateSnapshot {
                mmio_poisoned: poisoned,
                epoch: s.epoch.saturating_add(1),
                ..s
            })
        })
    }

    /// Atomically transitions any non-`Detached` state into the absorbing
    /// [`VmmPhase::Detached`] state with `nvme_hot_unplugged = true`.
    /// Idempotent when already `Detached` (returns `Ok` without losing bits).
    pub fn detach_nvme(&self) -> VmmStateSnapshot {
        match self.cas_update(|s| {
            if s.phase == VmmPhase::Detached && s.nvme_hot_unplugged {
                return None;
            }
            Some(VmmStateSnapshot {
                phase: VmmPhase::Detached,
                nvme_hot_unplugged: true,
                epoch: s.epoch.saturating_add(1),
                ..s
            })
        }) {
            Ok(next) | Err(next) => next,
        }
    }

    /// Transitions `Running | Configured -> Stopping -> Stopped`, refusing to
    /// leave the absorbing [`VmmPhase::Detached`] state.
    pub fn shutdown(&self) -> Result<VmmStateSnapshot, VmmStateSnapshot> {
        self.cas_update(|s| match s.phase {
            VmmPhase::Configured | VmmPhase::Running | VmmPhase::Stopping => {
                Some(VmmStateSnapshot {
                    phase: VmmPhase::Stopped,
                    epoch: s.epoch.saturating_add(1),
                    ..s
                })
            }
            _ => None,
        })
    }

    /// Records a failed RPC authentication attempt, saturating at [`MAX_AUTH_FAILURES`].
    pub fn record_auth_failure(&self) -> VmmStateSnapshot {
        match self.cas_update(|s| {
            if s.auth_failures >= MAX_AUTH_FAILURES {
                return None;
            }
            Some(VmmStateSnapshot {
                auth_failures: s.auth_failures.saturating_add(1),
                ..s
            })
        }) {
            Ok(next) | Err(next) => next,
        }
    }

    /// Clears consecutive failed auth count after a verified token (only when not locked out).
    pub fn reset_auth_failures(&self) -> Result<VmmStateSnapshot, VmmStateSnapshot> {
        self.cas_update(|s| {
            if s.auth_failures >= MAX_AUTH_FAILURES {
                return None;
            }
            Some(VmmStateSnapshot {
                auth_failures: 0,
                ..s
            })
        })
    }
}
