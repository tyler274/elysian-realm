//! Architecture-specific raw syscall entry trampolines and safe Linux host
//! wrappers (zero `libc` crate dependency).

#[cfg(all(target_arch = "aarch64", not(miri), not(kani)))]
pub mod aarch64;
#[cfg(all(target_arch = "x86_64", not(miri), not(kani)))]
pub mod x86_64;

#[cfg(all(target_os = "linux", not(miri), not(kani)))]
use crate::abi::{ClockId, DirectSyscall, MAX_PATH_BYTES, OpenHow, Timespec};
#[cfg(all(target_os = "linux", not(miri), not(kani)))]
use crate::backend::KernelArch;
#[cfg(all(target_os = "linux", not(miri), not(kani)))]
use crate::core::{
    Fd, RawFd, encode_cstr_path, validate_getrandom_flags, validate_open_how, validate_pipe2_flags,
};
#[cfg(all(target_os = "linux", not(miri), not(kani)))]
use crate::error::ElysiaError;

#[cfg(all(target_arch = "x86_64", target_os = "linux", not(miri), not(kani)))]
const HOST_ARCH: KernelArch = KernelArch::X86_64;
#[cfg(all(target_arch = "aarch64", target_os = "linux", not(miri), not(kani)))]
const HOST_ARCH: KernelArch = KernelArch::Aarch64;

/// Dispatches a raw 6-argument syscall on the active target architecture.
///
/// # Safety
///
/// Callers must guarantee `nr` and `args` satisfy the kernel syscall ABI and
/// all pointer/aliasing requirements.
#[inline]
pub unsafe fn raw_syscall6(nr: u64, args: [u64; 6]) -> isize {
    #[cfg(all(target_arch = "x86_64", not(miri), not(kani)))]
    {
        // SAFETY: Preconditions are forwarded directly from the caller.
        unsafe { x86_64::syscall6(nr, args) }
    }
    #[cfg(all(target_arch = "aarch64", not(miri), not(kani)))]
    {
        // SAFETY: Preconditions are forwarded directly from the caller.
        unsafe { aarch64::syscall6(nr, args) }
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        not(miri),
        not(kani)
    )))]
    {
        let _ = (nr, args);
        -(crate::error::ENOSYS as isize)
    }
}

/// Calls `getpid(2)` directly without `libc`.
#[cfg(all(target_os = "linux", not(miri), not(kani)))]
pub fn host_getpid() -> Result<u32, ElysiaError> {
    let nr = DirectSyscall::Getpid.nr(HOST_ARCH);
    // SAFETY: `getpid` takes no arguments and cannot violate memory safety.
    let raw = unsafe { raw_syscall6(nr, [0; 6]) };
    ElysiaError::from_raw_result(raw).map(|v| v as u32)
}

/// Calls `gettid(2)` directly without `libc`.
#[cfg(all(target_os = "linux", not(miri), not(kani)))]
pub fn host_gettid() -> Result<u32, ElysiaError> {
    let nr = DirectSyscall::Gettid.nr(HOST_ARCH);
    // SAFETY: `gettid` takes no arguments and cannot violate memory safety.
    let raw = unsafe { raw_syscall6(nr, [0; 6]) };
    ElysiaError::from_raw_result(raw).map(|v| v as u32)
}

/// Calls `clock_gettime(2)` directly without `libc`.
#[cfg(all(target_os = "linux", not(miri), not(kani)))]
pub fn host_clock_gettime(clock: ClockId) -> Result<Timespec, ElysiaError> {
    let mut ts = Timespec::default();
    let nr = DirectSyscall::ClockGettime.nr(HOST_ARCH);
    // SAFETY: `ts` is a valid, uniquely borrowed `#[repr(C)]` `Timespec` buffer.
    let raw = unsafe { raw_syscall6(nr, [clock as i32 as u64, (&raw mut ts) as u64, 0, 0, 0, 0]) };
    ElysiaError::from_raw_result(raw)?;
    Ok(ts)
}

/// Calls `getrandom(2)` directly without `libc`.
#[cfg(all(target_os = "linux", not(miri), not(kani)))]
pub fn host_getrandom(buf: &mut [u8], flags: u32) -> Result<usize, ElysiaError> {
    validate_getrandom_flags(flags)?;
    if buf.is_empty() {
        return Ok(0);
    }
    let nr = DirectSyscall::Getrandom.nr(HOST_ARCH);
    // SAFETY: `buf` is a live writable slice of `buf.len()` bytes for the call duration.
    let raw = unsafe {
        raw_syscall6(
            nr,
            [
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                flags as u64,
                0,
                0,
                0,
            ],
        )
    };
    ElysiaError::from_raw_result(raw)
}

/// Calls `pipe2(2)` directly without `libc`, returning auto-closing RAII [`Fd`] ends.
#[cfg(all(target_os = "linux", not(miri), not(kani)))]
pub fn host_pipe2(flags: u32) -> Result<(Fd, Fd), ElysiaError> {
    validate_pipe2_flags(flags)?;
    let mut fds = [-1i32; 2];
    let nr = DirectSyscall::Pipe2.nr(HOST_ARCH);
    // SAFETY: `fds` is a valid writable `[i32; 2]` buffer for the call duration.
    let raw = unsafe { raw_syscall6(nr, [fds.as_mut_ptr() as u64, flags as u64, 0, 0, 0, 0]) };
    ElysiaError::from_raw_result(raw)?;
    let r = Fd::from_live(fds[0])?;
    let w = match Fd::from_live(fds[1]) {
        Ok(fd) => fd,
        Err(e) => {
            drop(r);
            return Err(e);
        }
    };
    Ok((r, w))
}

/// Calls `openat2(2)` directly without `libc`, returning an auto-closing RAII [`Fd`].
#[cfg(all(target_os = "linux", not(miri), not(kani)))]
pub fn host_openat2(dirfd: RawFd, path: &str, how: &OpenHow) -> Result<Fd, ElysiaError> {
    validate_open_how(how)?;
    let mut buf = [0u8; MAX_PATH_BYTES];
    let cstr = encode_cstr_path(path, &mut buf)?;
    let nr = DirectSyscall::Openat2.nr(HOST_ARCH);
    // SAFETY: `cstr` is NUL-terminated and live for the syscall, and `how` points
    // to a valid `#[repr(C)]` `OpenHow` of size `size_of::<OpenHow>()`.
    let raw = unsafe {
        raw_syscall6(
            nr,
            [
                dirfd as u64,
                cstr.as_ptr() as u64,
                (how as *const OpenHow) as u64,
                core::mem::size_of::<OpenHow>() as u64,
                0,
                0,
            ],
        )
    };
    let fd_num = ElysiaError::from_raw_result(raw)?;
    Fd::from_live(i32::try_from(fd_num).map_err(|_| ElysiaError::eoverflow())?)
}

/// Calls `read(2)` directly without `libc`.
#[cfg(all(target_os = "linux", not(miri), not(kani)))]
pub fn host_read(fd: &Fd, buf: &mut [u8]) -> Result<usize, ElysiaError> {
    if buf.is_empty() {
        return Ok(0);
    }
    let nr = DirectSyscall::Read.nr(HOST_ARCH);
    // SAFETY: `buf` is a live writable slice of `buf.len()` bytes for the call duration.
    let raw = unsafe {
        raw_syscall6(
            nr,
            [
                fd.as_raw() as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                0,
                0,
                0,
            ],
        )
    };
    ElysiaError::from_raw_result(raw)
}

/// Calls `write(2)` directly without `libc`.
#[cfg(all(target_os = "linux", not(miri), not(kani)))]
pub fn host_write(fd: &Fd, buf: &[u8]) -> Result<usize, ElysiaError> {
    if buf.is_empty() {
        return Ok(0);
    }
    let nr = DirectSyscall::Write.nr(HOST_ARCH);
    // SAFETY: `buf` is a live readable slice of `buf.len()` bytes for the call duration.
    let raw = unsafe {
        raw_syscall6(
            nr,
            [
                fd.as_raw() as u64,
                buf.as_ptr() as u64,
                buf.len() as u64,
                0,
                0,
                0,
            ],
        )
    };
    ElysiaError::from_raw_result(raw)
}

/// Calls `close(2)` directly without `libc`.
#[cfg(all(target_os = "linux", not(miri), not(kani)))]
pub fn host_close(raw_fd: RawFd) -> Result<(), ElysiaError> {
    if raw_fd < 0 {
        return Err(ElysiaError::ebadf());
    }
    let nr = DirectSyscall::Close.nr(HOST_ARCH);
    // SAFETY: `close` takes only a scalar descriptor integer and accesses no pointers.
    let raw = unsafe { raw_syscall6(nr, [raw_fd as u64, 0, 0, 0, 0, 0]) };
    ElysiaError::from_raw_result(raw).map(|_| ())
}
