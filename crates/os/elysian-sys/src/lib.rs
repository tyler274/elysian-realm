//! Clean-room pure-Rust, zero-`libc` direct-to-kernel syscall, linear RAII
//! capability handle, and `elysian-rt` bootstrap crate (`DAB-1873`, M41.2;
//! live `core::arch::asm!` syscall trampoline added in `DAB-3410`, M49.3).

#![cfg_attr(not(any(test, loom)), no_std)]
#![deny(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

#[forbid(unsafe_code)]
pub mod abi;
#[allow(unsafe_code)]
pub mod arch;
#[forbid(unsafe_code)]
pub mod backend;
#[forbid(unsafe_code)]
pub mod cap;
#[forbid(unsafe_code)]
pub mod core;
#[forbid(unsafe_code)]
pub mod elysia_ext;
#[forbid(unsafe_code)]
pub mod errno;
#[forbid(unsafe_code)]
pub mod error;
#[forbid(unsafe_code)]
pub mod latch;
#[forbid(unsafe_code)]
pub mod linux74;
#[forbid(unsafe_code)]
pub mod native;
#[forbid(unsafe_code)]
pub mod rt;
#[forbid(unsafe_code)]
pub mod types;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use abi::{
    AF_NETLINK, AT_FDCWD, ClockId, DirectSyscall, EPOLL_CLOEXEC, GRND_ALLOWED_FLAGS, GRND_NONBLOCK,
    GRND_RANDOM, MAX_PATH_BYTES, MFD_ALLOW_SEALING, MFD_ALLOWED_FLAGS, MFD_CLOEXEC,
    NETLINK_GENERIC, NETLINK_KOBJECT_UEVENT, NETLINK_NETFILTER, NETLINK_RDMA, NETLINK_ROUTE,
    NSEC_PER_SEC, O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY,
    OPEN_ALLOWED_FLAGS, OpenHow, PIPE2_ALLOWED_FLAGS, RESOLVE_ALLOWED_FLAGS, RESOLVE_BENEATH,
    RESOLVE_CACHED, RESOLVE_IN_ROOT, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV,
    Timespec,
};
pub use backend::{KernelArch, MAX_MOCK_CAPS, MockKernelBackend, RawKernelBackend, SyscallFrame};
pub use cap::{
    BorrowedCap, CAP_RIGHT_CLOSE, CAP_RIGHT_CTRL, CAP_RIGHT_MAP, CAP_RIGHT_READ, CAP_RIGHT_WRITE,
    CAP_RIGHTS_ALL, CapId, CapKind, CapRights, OwnedCap,
};
pub use core::{
    Fd, RawFd, encode_cstr_path, is_supported_netlink_proto, validate_epoll_flags,
    validate_getrandom_flags, validate_memfd_flags, validate_open_how, validate_pipe2_flags,
};
pub use elysia_ext::{ElysiaNtsyncDesc, ElysiaVehDesc, MAX_NTSYNC_WAIT_OBJECTS, MAX_VEH_DEPTH};
pub use errno::{
    EAGAIN, EEXIST, EINTR, ELOOP, ENODEV, ENOTDIR, EOPNOTSUPP, EPIPE, ERANGE, ESPIPE, ETIMEDOUT,
    EXDEV, Errno, errno_name,
};
pub use error::{
    EACCES, EBADF, EFAULT, EINVAL, EIO, ENOENT, ENOMEM, ENOSYS, EOVERFLOW, EPERM, ElysiaError,
};
pub use latch::{AtomicSysLatch, SYS_EPOCH_STEP, SYS_FAULT_BIT, SYS_READY_BIT};
pub use linux74::{
    FUTEX_WAITV_MAX, IORING_OP_FUTEX_WAIT, IORING_OP_FUTEX_WAKE, IORING_OP_RECV_ZC,
    IORING_OP_SEND_ZC, IORING_SETUP_DEFER_TASKRUN, IOURING_MAX_ENTRIES, LANDLOCK_ABI_V6,
    Linux74Syscall, build_futex_waitv, build_io_uring_setup, build_landlock_create,
    build_modern_frame, build_mseal, build_pidfd_open,
};
pub use native::{
    ELYSIA_NATIVE_SYS_BASE, MAX_NVME_P2P_BYTES, SYS_ELYSIA_ALSA_MMAP_SYNC,
    SYS_ELYSIA_DMABUF_NVME_P2P, SYS_ELYSIA_FAST_VEH_TEB, SYS_ELYSIA_NTSYNC_IOCP,
    SYS_ELYSIA_VGSP_SLICE, SYS_ELYSIA_WRITE_WATCH, SYS_ELYSIA_ZFS_DATASET_OP, alsa_mmap_sync,
    configure_fast_veh_teb, ntsync_iocp_wait, query_write_watch, submit_dmabuf_nvme_p2p,
    vgsp_slice_ctrl, zfs_dataset_op,
};
pub use rt::{
    ElfAuxv, MAX_TLS_BYTES, MIN_STACK_BYTES, StartupPlan, TlsBlockSpec, USER_VA_LIMIT_X86_64,
    validate_startup_plan,
};
