//! Pure-safe POSIX `futex`, `pthread_mutex`, `pthread_once`, and `clone` flag
//! primitives for `elysian-relibc` (`DAB-613`, `DAB-614`).
//!
//! Uses `core::sync::atomic` in production and `loom::sync::atomic` under
//! `--cfg loom` for exhaustive DPOR verification.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU32, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU32, Ordering};

use crate::abi::errno;

/// Linux `FUTEX_WAIT` (`include/uapi/linux/futex.h`).
pub const FUTEX_WAIT: u32 = 0;
/// Linux `FUTEX_WAKE`.
pub const FUTEX_WAKE: u32 = 1;
/// Linux `FUTEX_PRIVATE_FLAG`.
pub const FUTEX_PRIVATE_FLAG: u32 = 128;
/// Linux `FUTEX_CLOCK_REALTIME`.
pub const FUTEX_CLOCK_REALTIME: u32 = 256;
/// Linux `FUTEX_WAIT_PRIVATE`.
pub const FUTEX_WAIT_PRIVATE: u32 = FUTEX_WAIT | FUTEX_PRIVATE_FLAG;
/// Linux `FUTEX_WAKE_PRIVATE`.
pub const FUTEX_WAKE_PRIVATE: u32 = FUTEX_WAKE | FUTEX_PRIVATE_FLAG;
/// Recognized command mask (`op & 0x7F`).
const FUTEX_CMD_MASK: u32 = !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);

/// Mandatory `clone(2)` flags for POSIX thread creation (`pthread_create`).
pub const CLONE_VM: u64 = 0x0000_0100;
/// Share filesystem info.
pub const CLONE_FS: u64 = 0x0000_0200;
/// Share file descriptor table.
pub const CLONE_FILES: u64 = 0x0000_0400;
/// Share signal handlers.
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
/// Place child in same thread group.
pub const CLONE_THREAD: u64 = 0x0001_0000;
/// Minimum flag set required for `pthread_create`.
pub const PTHREAD_CLONE_REQUIRED: u64 =
    CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;

/// Validated `futex(2)` operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FutexOp {
    /// Wait if `*uaddr == expected`.
    Wait {
        /// Whether `FUTEX_PRIVATE_FLAG` is set.
        private: bool,
        /// Whether `FUTEX_CLOCK_REALTIME` is set.
        realtime: bool,
    },
    /// Wake up to `n` waiters.
    Wake {
        /// Whether `FUTEX_PRIVATE_FLAG` is set.
        private: bool,
    },
}

/// Validates raw Linux `futex(2)` `op` word, rejecting unknown flags/commands.
#[inline]
pub const fn decode_futex_op(raw_op: u32) -> Result<FutexOp, i32> {
    let cmd = raw_op & FUTEX_CMD_MASK;
    let private = (raw_op & FUTEX_PRIVATE_FLAG) != 0;
    let realtime = (raw_op & FUTEX_CLOCK_REALTIME) != 0;
    match cmd {
        FUTEX_WAIT => Ok(FutexOp::Wait { private, realtime }),
        FUTEX_WAKE if !realtime => Ok(FutexOp::Wake { private }),
        _ => Err(errno::EINVAL),
    }
}

/// Validates that `clone_flags` satisfies Linux `pthread_create` invariants.
#[inline]
pub const fn validate_pthread_clone_flags(clone_flags: u64) -> Result<(), i32> {
    if (clone_flags & PTHREAD_CLONE_REQUIRED) != PTHREAD_CLONE_REQUIRED {
        return Err(errno::EINVAL);
    }
    Ok(())
}

/// 3-state futex-backed mutex word (`0 = unlocked`, `1 = locked (uncontended)`,
/// `2 = locked (contended)`).
pub const MUTEX_UNLOCKED: u32 = 0;
/// Locked without known waiters.
pub const MUTEX_LOCKED: u32 = 1;
/// Locked with potential waiters requiring `FUTEX_WAKE`.
pub const MUTEX_CONTENDED: u32 = 2;

/// Pure-safe atomic `pthread_mutex_t` state machine.
#[derive(Debug)]
pub struct PthreadMutexWord {
    state: AtomicU32,
}

impl Default for PthreadMutexWord {
    fn default() -> Self {
        Self::new()
    }
}

impl PthreadMutexWord {
    /// Creates an unlocked mutex word.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU32::new(MUTEX_UNLOCKED),
        }
    }

    /// Non-blocking `pthread_mutex_trylock`.
    pub fn try_lock(&self) -> Result<(), i32> {
        self.state
            .compare_exchange(
                MUTEX_UNLOCKED,
                MUTEX_LOCKED,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .map(|_| ())
            .map_err(|_| errno::EBUSY)
    }

    /// Marks contention and returns the value to pass to `FUTEX_WAIT_PRIVATE`
    /// if the lock is still held, or `Ok(true)` if the lock was acquired.
    pub fn lock_or_wait_val(&self) -> Result<bool, u32> {
        if self.try_lock().is_ok() {
            return Ok(true);
        }
        let prev = self.state.swap(MUTEX_CONTENDED, Ordering::Acquire);
        if prev == MUTEX_UNLOCKED {
            Ok(true)
        } else {
            Err(MUTEX_CONTENDED)
        }
    }

    /// Unlocks the mutex; returns `true` iff waiters must be woken via
    /// `FUTEX_WAKE_PRIVATE`.
    pub fn unlock(&self) -> bool {
        let prev = self.state.swap(MUTEX_UNLOCKED, Ordering::Release);
        prev == MUTEX_CONTENDED
    }

    /// Reads the current state word (`Acquire`).
    #[must_use]
    pub fn load(&self) -> u32 {
        self.state.load(Ordering::Acquire)
    }
}

/// `pthread_once_t` states.
const ONCE_INIT: u32 = 0;
const ONCE_RUNNING: u32 = 1;
const ONCE_DONE: u32 = 2;

/// Pure-safe `pthread_once_t` single-initialization state machine.
#[derive(Debug)]
pub struct PthreadOnceWord {
    state: AtomicU32,
}

impl Default for PthreadOnceWord {
    fn default() -> Self {
        Self::new()
    }
}

impl PthreadOnceWord {
    /// Creates an uninitialized `pthread_once` token.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU32::new(ONCE_INIT),
        }
    }

    /// Attempts to claim execution of the one-time initializer. Returns
    /// `Ok(true)` for exactly one caller, `Ok(false)` once complete, or
    /// `Err(EAGAIN)` while another thread is currently executing it.
    pub fn begin_once(&self) -> Result<bool, i32> {
        match self.state.compare_exchange(
            ONCE_INIT,
            ONCE_RUNNING,
            Ordering::Acquire,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(true),
            Err(ONCE_DONE) => Ok(false),
            Err(_) => Err(errno::EAGAIN),
        }
    }

    /// Marks the one-time initializer complete (`Release`).
    pub fn finish_once(&self) {
        self.state.store(ONCE_DONE, Ordering::Release);
    }

    /// Returns `true` if initialization has completed.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.state.load(Ordering::Acquire) == ONCE_DONE
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn futex_op_clone_flags_mutex_and_once() {
        assert_eq!(
            decode_futex_op(FUTEX_WAIT_PRIVATE),
            Ok(FutexOp::Wait {
                private: true,
                realtime: false
            })
        );
        assert_eq!(
            decode_futex_op(FUTEX_WAKE_PRIVATE),
            Ok(FutexOp::Wake { private: true })
        );
        assert_eq!(
            decode_futex_op(FUTEX_WAKE | FUTEX_CLOCK_REALTIME),
            Err(errno::EINVAL)
        );
        assert_eq!(decode_futex_op(99), Err(errno::EINVAL));

        assert_eq!(validate_pthread_clone_flags(PTHREAD_CLONE_REQUIRED), Ok(()));
        assert_eq!(validate_pthread_clone_flags(CLONE_VM), Err(errno::EINVAL));

        let m = PthreadMutexWord::new();
        assert_eq!(m.try_lock(), Ok(()));
        assert_eq!(m.try_lock(), Err(errno::EBUSY));
        assert_eq!(m.lock_or_wait_val(), Err(MUTEX_CONTENDED));
        assert!(m.unlock());
        assert_eq!(m.load(), MUTEX_UNLOCKED);

        let once = PthreadOnceWord::new();
        assert_eq!(once.begin_once(), Ok(true));
        assert_eq!(once.begin_once(), Err(errno::EAGAIN));
        once.finish_once();
        assert_eq!(once.begin_once(), Ok(false));
        assert!(once.is_done());
    }
}
