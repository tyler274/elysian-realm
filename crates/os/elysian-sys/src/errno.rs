//! Typed `Errno` alias, additional POSIX/Linux errno constants, and
//! allocation-free errno names (zero thread-local `errno`).

pub use crate::error::{
    EACCES, EBADF, EFAULT, EINVAL, EIO, ENOENT, ENOMEM, ENOSYS, EOVERFLOW, EPERM, ElysiaError,
};

/// Resource temporarily unavailable (`EAGAIN` / `EWOULDBLOCK`).
pub const EAGAIN: i32 = 11;
/// Interrupted system call (`EINTR`).
pub const EINTR: i32 = 4;
/// File exists (`EEXIST`).
pub const EEXIST: i32 = 17;
/// Cross-device link or `RESOLVE_BENEATH` escape (`EXDEV`).
pub const EXDEV: i32 = 18;
/// No such device (`ENODEV`).
pub const ENODEV: i32 = 19;
/// Not a directory (`ENOTDIR`).
pub const ENOTDIR: i32 = 20;
/// Is a directory (`EISDIR`).
pub const EISDIR: i32 = 21;
/// Illegal seek on a pipe (`ESPIPE`).
pub const ESPIPE: i32 = 29;
/// Broken pipe (`EPIPE`).
pub const EPIPE: i32 = 32;
/// Numeric result out of range (`ERANGE`).
pub const ERANGE: i32 = 34;
/// Too many symbolic links (`ELOOP`).
pub const ELOOP: i32 = 40;
/// Operation not supported (`EOPNOTSUPP`).
pub const EOPNOTSUPP: i32 = 95;
/// Connection or operation timed out (`ETIMEDOUT`).
pub const ETIMEDOUT: i32 = 110;

/// Typed non-zero POSIX/Linux errno code (alias for [`ElysiaError`]).
pub type Errno = ElysiaError;

/// Returns a short static symbolic name for a positive errno code.
pub const fn errno_name(code: i32) -> &'static str {
    match code {
        EPERM => "EPERM",
        ENOENT => "ENOENT",
        EINTR => "EINTR",
        EIO => "EIO",
        EBADF => "EBADF",
        EAGAIN => "EAGAIN",
        ENOMEM => "ENOMEM",
        EACCES => "EACCES",
        EFAULT => "EFAULT",
        EEXIST => "EEXIST",
        EXDEV => "EXDEV",
        ENODEV => "ENODEV",
        ENOTDIR => "ENOTDIR",
        EISDIR => "EISDIR",
        EINVAL => "EINVAL",
        ESPIPE => "ESPIPE",
        EPIPE => "EPIPE",
        ERANGE => "ERANGE",
        ENOSYS => "ENOSYS",
        ELOOP => "ELOOP",
        EOVERFLOW => "EOVERFLOW",
        EOPNOTSUPP => "EOPNOTSUPP",
        ETIMEDOUT => "ETIMEDOUT",
        _ => "UNKNOWN",
    }
}
