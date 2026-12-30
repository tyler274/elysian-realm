//! Pure-safe Linux 7.4+ and Elysia syscall numbers, flag bitmasks, and
//! `#[repr(C)]` ABI structs shared across `x86_64` and `aarch64`.

use crate::backend::KernelArch;

/// Use current working directory for `*at` syscalls (`AT_FDCWD`).
pub const AT_FDCWD: i32 = -100;

/// Open read-only (`O_RDONLY`).
pub const O_RDONLY: u64 = 0;
/// Open write-only (`O_WRONLY`).
pub const O_WRONLY: u64 = 1;
/// Open read-write (`O_RDWR`).
pub const O_RDWR: u64 = 2;
/// Set non-blocking mode (`O_NONBLOCK`).
pub const O_NONBLOCK: u64 = 0o4000;
/// Do not follow final symlink (`O_NOFOLLOW`).
pub const O_NOFOLLOW: u64 = 0o40_0000;
/// Set close-on-exec flag (`O_CLOEXEC`).
pub const O_CLOEXEC: u64 = 0o200_0000;
/// Allowed `openat2` access-mode and modifier bits validated by `elysian-sys`.
pub const OPEN_ALLOWED_FLAGS: u64 = O_RDWR | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC;

/// `openat2` resolve flag: block escapes above `dirfd`.
pub const RESOLVE_BENEATH: u64 = 0x08;
/// `openat2` resolve flag: treat `dirfd` as root.
pub const RESOLVE_IN_ROOT: u64 = 0x10;
/// `openat2` resolve flag: forbid symlink traversal.
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
/// `openat2` resolve flag: forbid magic-link traversal.
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
/// `openat2` resolve flag: forbid mountpoint crossings.
pub const RESOLVE_NO_XDEV: u64 = 0x01;
/// `openat2` resolve flag: require cached-only lookup.
pub const RESOLVE_CACHED: u64 = 0x20;
/// Bitmask of all defined Linux `openat2` `RESOLVE_*` flags.
pub const RESOLVE_ALLOWED_FLAGS: u64 = RESOLVE_NO_XDEV
    | RESOLVE_NO_MAGICLINKS
    | RESOLVE_NO_SYMLINKS
    | RESOLVE_BENEATH
    | RESOLVE_IN_ROOT
    | RESOLVE_CACHED;

/// `pipe2` allowed flag mask (`O_NONBLOCK | O_CLOEXEC`).
pub const PIPE2_ALLOWED_FLAGS: u32 = (O_NONBLOCK | O_CLOEXEC) as u32;
/// `epoll_create1` close-on-exec flag (`EPOLL_CLOEXEC`).
pub const EPOLL_CLOEXEC: u32 = O_CLOEXEC as u32;
/// `memfd_create` close-on-exec flag (`MFD_CLOEXEC`).
pub const MFD_CLOEXEC: u32 = 0x0001;
/// `memfd_create` allow file sealing (`MFD_ALLOW_SEALING`).
pub const MFD_ALLOW_SEALING: u32 = 0x0002;
/// `memfd_create` allowed flag mask.
pub const MFD_ALLOWED_FLAGS: u32 = MFD_CLOEXEC | MFD_ALLOW_SEALING;

/// `getrandom` non-blocking flag (`GRND_NONBLOCK`).
pub const GRND_NONBLOCK: u32 = 0x0001;
/// `getrandom` random source flag (`GRND_RANDOM`).
pub const GRND_RANDOM: u32 = 0x0002;
/// `getrandom` allowed flag mask.
pub const GRND_ALLOWED_FLAGS: u32 = GRND_NONBLOCK | GRND_RANDOM;

/// Linux `AF_NETLINK` address family (`16`).
pub const AF_NETLINK: i32 = 16;
/// Linux `NETLINK_ROUTE` protocol (`0`).
pub const NETLINK_ROUTE: i32 = 0;
/// Linux `NETLINK_NETFILTER` protocol (`12`).
pub const NETLINK_NETFILTER: i32 = 12;
/// Linux `NETLINK_KOBJECT_UEVENT` protocol (`15`).
pub const NETLINK_KOBJECT_UEVENT: i32 = 15;
/// Linux `NETLINK_GENERIC` protocol (`16`).
pub const NETLINK_GENERIC: i32 = 16;
/// Linux `NETLINK_RDMA` protocol (`20`).
pub const NETLINK_RDMA: i32 = 20;

/// Maximum nanoseconds allowed in a normalized `Timespec`.
pub const NSEC_PER_SEC: i64 = 1_000_000_000;
/// Maximum byte length accepted by `nul_terminate_bounded` for path arguments.
pub const MAX_PATH_BYTES: usize = 4096;

/// Linux `clock_gettime` clock identifiers.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockId {
    /// Wall-clock time (`CLOCK_REALTIME = 0`).
    Realtime = 0,
    /// Monotonic time (`CLOCK_MONOTONIC = 1`).
    Monotonic = 1,
    /// Raw hardware monotonic time (`CLOCK_MONOTONIC_RAW = 4`).
    MonotonicRaw = 4,
    /// Boot-time clock including suspend (`CLOCK_BOOTTIME = 7`).
    Boottime = 7,
}

/// Linux `struct timespec` ABI layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timespec {
    /// Whole seconds.
    pub tv_sec: i64,
    /// Nanoseconds in `[0, 999_999_999]`.
    pub tv_nsec: i64,
}

/// Linux `struct open_how` ABI layout passed to `openat2(2)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenHow {
    /// `O_*` flags.
    pub flags: u64,
    /// File creation mode bits (when `O_CREAT`/`O_TMPFILE` is set).
    pub mode: u64,
    /// `RESOLVE_*` path resolution flags.
    pub resolve: u64,
}

/// Direct Linux 7.4+ and baseline syscall identifiers for `x86_64` and `aarch64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectSyscall {
    /// `read(fd, buf, count)`.
    Read,
    /// `write(fd, buf, count)`.
    Write,
    /// `close(fd)`.
    Close,
    /// `getpid()`.
    Getpid,
    /// `gettid()`.
    Gettid,
    /// `socket(domain, type, protocol)`.
    Socket,
    /// `bind(fd, addr, addrlen)`.
    Bind,
    /// `clock_gettime(clockid, tp)`.
    ClockGettime,
    /// `epoll_ctl(epfd, op, fd, event)`.
    EpollCtl,
    /// `epoll_create1(flags)`.
    EpollCreate1,
    /// `pipe2(fds, flags)`.
    Pipe2,
    /// `getrandom(buf, buflen, flags)`.
    Getrandom,
    /// `memfd_create(name, flags)`.
    MemfdCreate,
    /// `io_uring_setup(entries, params)`.
    IoUringSetup,
    /// `pidfd_open(pid, flags)`.
    PidfdOpen,
    /// `openat2(dirfd, pathname, how, size)`.
    Openat2,
    /// `epoll_pwait2(epfd, events, maxevents, timeout, sigmask, sigsetsize)`.
    EpollPwait2,
    /// `futex_waitv(waiters, nr_futexes, flags, timeout, clockid)`.
    FutexWaitv,
}

impl DirectSyscall {
    /// Returns the architecture-specific syscall number for `arch`.
    pub const fn nr(self, arch: KernelArch) -> u64 {
        match (self, arch) {
            (Self::Read, KernelArch::X86_64) => 0,
            (Self::Read, KernelArch::Aarch64) => 63,
            (Self::Write, KernelArch::X86_64) => 1,
            (Self::Write, KernelArch::Aarch64) => 64,
            (Self::Close, KernelArch::X86_64) => 3,
            (Self::Close, KernelArch::Aarch64) => 57,
            (Self::Getpid, KernelArch::X86_64) => 39,
            (Self::Getpid, KernelArch::Aarch64) => 172,
            (Self::Gettid, KernelArch::X86_64) => 186,
            (Self::Gettid, KernelArch::Aarch64) => 178,
            (Self::Socket, KernelArch::X86_64) => 41,
            (Self::Socket, KernelArch::Aarch64) => 198,
            (Self::Bind, KernelArch::X86_64) => 49,
            (Self::Bind, KernelArch::Aarch64) => 200,
            (Self::ClockGettime, KernelArch::X86_64) => 228,
            (Self::ClockGettime, KernelArch::Aarch64) => 113,
            (Self::EpollCtl, KernelArch::X86_64) => 233,
            (Self::EpollCtl, KernelArch::Aarch64) => 21,
            (Self::EpollCreate1, KernelArch::X86_64) => 291,
            (Self::EpollCreate1, KernelArch::Aarch64) => 20,
            (Self::Pipe2, KernelArch::X86_64) => 293,
            (Self::Pipe2, KernelArch::Aarch64) => 59,
            (Self::Getrandom, KernelArch::X86_64) => 318,
            (Self::Getrandom, KernelArch::Aarch64) => 278,
            (Self::MemfdCreate, KernelArch::X86_64) => 319,
            (Self::MemfdCreate, KernelArch::Aarch64) => 279,
            (Self::IoUringSetup, _) => 425,
            (Self::PidfdOpen, _) => 434,
            (Self::Openat2, _) => 437,
            (Self::EpollPwait2, _) => 441,
            (Self::FutexWaitv, _) => 449,
        }
    }
}
