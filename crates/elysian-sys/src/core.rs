//! Pure-safe descriptor types, ABI flag validation, and NUL-terminated path
//! framing shared by both mock and direct-syscall backends.

use crate::abi::{
    EPOLL_CLOEXEC, GRND_ALLOWED_FLAGS, MFD_ALLOWED_FLAGS, NETLINK_GENERIC, NETLINK_KOBJECT_UEVENT,
    NETLINK_NETFILTER, NETLINK_RDMA, NETLINK_ROUTE, OPEN_ALLOWED_FLAGS, OpenHow,
    PIPE2_ALLOWED_FLAGS, RESOLVE_ALLOWED_FLAGS,
};
use crate::error::ElysiaError;

/// Raw file descriptor integer.
pub type RawFd = i32;

/// Validated non-negative RAII file descriptor handle (non-`Copy`, non-`Clone`).
///
/// Ownership is explicit: callers can transfer ownership via [`Fd::into_raw`]
/// or close deterministically via [`Fd::close_with`]. On Linux hosts, dropping
/// a live `Fd` created by the direct-syscall wrappers closes it automatically.
#[derive(Debug, PartialEq, Eq)]
pub struct Fd {
    raw: RawFd,
    auto_close: bool,
}

impl Fd {
    /// Wraps a non-negative raw descriptor without automatic host close
    /// (for mock backends and explicit `close_with` flows).
    pub const fn new(raw: RawFd) -> Result<Self, ElysiaError> {
        if raw < 0 {
            return Err(ElysiaError::ebadf());
        }
        Ok(Self {
            raw,
            auto_close: false,
        })
    }

    /// Wraps a non-negative raw descriptor owned by the live Linux host kernel,
    /// closing it automatically on `Drop` if not consumed first.
    pub const fn from_live(raw: RawFd) -> Result<Self, ElysiaError> {
        if raw < 0 {
            return Err(ElysiaError::ebadf());
        }
        Ok(Self {
            raw,
            auto_close: true,
        })
    }

    /// Returns the raw integer descriptor without relinquishing ownership.
    pub const fn as_raw(&self) -> RawFd {
        self.raw
    }

    /// Releases ownership and returns the raw descriptor integer without closing it.
    pub fn into_raw(mut self) -> RawFd {
        self.auto_close = false;
        self.raw
    }

    /// Closes the descriptor deterministically through `closer`, preventing
    /// any second close on `Drop`.
    pub fn close_with<F, E>(mut self, closer: F) -> Result<(), E>
    where
        F: FnOnce(RawFd) -> Result<(), E>,
    {
        self.auto_close = false;
        closer(self.raw)
    }
}

impl Drop for Fd {
    fn drop(&mut self) {
        if self.auto_close && self.raw >= 0 {
            #[cfg(all(target_os = "linux", not(miri), not(kani)))]
            {
                let _ = crate::arch::host_close(self.raw);
            }
            self.auto_close = false;
        }
    }
}

/// Validates an [`OpenHow`] structure for `openat2(2)`.
pub const fn validate_open_how(how: &OpenHow) -> Result<(), ElysiaError> {
    if (how.flags & !OPEN_ALLOWED_FLAGS) != 0 {
        return Err(ElysiaError::einval());
    }
    if (how.resolve & !RESOLVE_ALLOWED_FLAGS) != 0 {
        return Err(ElysiaError::einval());
    }
    if (how.mode & !0o7777) != 0 {
        return Err(ElysiaError::einval());
    }
    Ok(())
}

/// Validates flags for `pipe2(2)`.
pub const fn validate_pipe2_flags(flags: u32) -> Result<(), ElysiaError> {
    if (flags & !PIPE2_ALLOWED_FLAGS) != 0 {
        return Err(ElysiaError::einval());
    }
    Ok(())
}

/// Validates flags for `epoll_create1(2)`.
pub const fn validate_epoll_flags(flags: u32) -> Result<(), ElysiaError> {
    if (flags & !EPOLL_CLOEXEC) != 0 {
        return Err(ElysiaError::einval());
    }
    Ok(())
}

/// Validates flags for `memfd_create(2)`.
pub const fn validate_memfd_flags(flags: u32) -> Result<(), ElysiaError> {
    if (flags & !MFD_ALLOWED_FLAGS) != 0 {
        return Err(ElysiaError::einval());
    }
    Ok(())
}

/// Validates flags for `getrandom(2)`.
pub const fn validate_getrandom_flags(flags: u32) -> Result<(), ElysiaError> {
    if (flags & !GRND_ALLOWED_FLAGS) != 0 {
        return Err(ElysiaError::einval());
    }
    Ok(())
}

/// Returns `true` when `proto` is a supported Netlink protocol number.
pub const fn is_supported_netlink_proto(proto: i32) -> bool {
    matches!(
        proto,
        NETLINK_ROUTE | NETLINK_NETFILTER | NETLINK_KOBJECT_UEVENT | NETLINK_GENERIC | NETLINK_RDMA
    )
}

/// Copies `path` into `buf` with a trailing NUL byte, rejecting empty paths,
/// interior NUL bytes, and paths that do not fit inside `buf`.
pub fn encode_cstr_path<'a, const N: usize>(
    path: &str,
    buf: &'a mut [u8; N],
) -> Result<&'a [u8], ElysiaError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() >= N || bytes.contains(&0) {
        return Err(ElysiaError::einval());
    }
    buf[..bytes.len()].copy_from_slice(bytes);
    buf[bytes.len()] = 0;
    Ok(&buf[..=bytes.len()])
}
