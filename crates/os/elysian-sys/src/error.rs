//! Typed `NonZeroI32` error model for `elysian-sys` (zero thread-local `errno`).

use core::num::NonZeroI32;

/// Well-known negative Linux/Elysia ABI errno codes.
pub const EPERM: i32 = 1;
/// No such file, object, or capability.
pub const ENOENT: i32 = 2;
/// Bad capability or file descriptor handle.
pub const EBADF: i32 = 9;
/// Out of memory or table capacity.
pub const ENOMEM: i32 = 12;
/// Permission or capability rights denied.
pub const EACCES: i32 = 13;
/// Bad address or unaligned pointer/range.
pub const EFAULT: i32 = 14;
/// Invalid argument.
pub const EINVAL: i32 = 22;
/// Operation not supported by backend.
pub const ENOSYS: i32 = 38;
/// Arithmetic overflow or range limit exceeded.
pub const EOVERFLOW: i32 = 75;
/// Device or runtime latch permanently faulted.
pub const EIO: i32 = 5;

/// Typed error carrying a non-zero positive errno code (no global/TLS `errno`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ElysiaError {
    code: NonZeroI32,
}

impl ElysiaError {
    /// Constructs an [`ElysiaError`] from a positive errno value.
    pub const fn from_errno(code: i32) -> Option<Self> {
        if code <= 0 {
            return None;
        }
        match NonZeroI32::new(code) {
            Some(nz) => Some(Self { code: nz }),
            None => None,
        }
    }

    /// Converts a raw negative syscall return value (`-errno`) into `Err(ElysiaError)`.
    pub const fn from_raw_result(raw: isize) -> Result<usize, Self> {
        if raw >= 0 {
            return Ok(raw as usize);
        }
        if raw < -(i32::MAX as isize) {
            return Err(Self::eio());
        }
        match Self::from_errno((-raw) as i32) {
            Some(err) => Err(err),
            None => Err(Self::eio()),
        }
    }

    /// Returns the positive errno code.
    pub const fn errno(self) -> i32 {
        self.code.get()
    }

    /// Returns `EINVAL`.
    pub const fn einval() -> Self {
        Self {
            code: match NonZeroI32::new(EINVAL) {
                Some(v) => v,
                None => unreachable!(),
            },
        }
    }

    /// Returns `EBADF`.
    pub const fn ebadf() -> Self {
        Self {
            code: match NonZeroI32::new(EBADF) {
                Some(v) => v,
                None => unreachable!(),
            },
        }
    }

    /// Returns `EACCES`.
    pub const fn eacces() -> Self {
        Self {
            code: match NonZeroI32::new(EACCES) {
                Some(v) => v,
                None => unreachable!(),
            },
        }
    }

    /// Returns `ENOMEM`.
    pub const fn enomem() -> Self {
        Self {
            code: match NonZeroI32::new(ENOMEM) {
                Some(v) => v,
                None => unreachable!(),
            },
        }
    }

    /// Returns `ENOSYS`.
    pub const fn enosys() -> Self {
        Self {
            code: match NonZeroI32::new(ENOSYS) {
                Some(v) => v,
                None => unreachable!(),
            },
        }
    }

    /// Returns `EOVERFLOW`.
    pub const fn eoverflow() -> Self {
        Self {
            code: match NonZeroI32::new(EOVERFLOW) {
                Some(v) => v,
                None => unreachable!(),
            },
        }
    }

    /// Returns `EIO`.
    pub const fn eio() -> Self {
        Self {
            code: match NonZeroI32::new(EIO) {
                Some(v) => v,
                None => unreachable!(),
            },
        }
    }
}
