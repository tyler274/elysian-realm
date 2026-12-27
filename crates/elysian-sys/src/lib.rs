//! Clean-room pure-Rust, zero-`libc` direct-to-kernel syscall, linear RAII
//! capability handle, and `elysian-rt` bootstrap crate (`DAB-1873`, M41.2).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod backend;
pub mod cap;
pub mod error;
pub mod latch;
pub mod linux74;
pub mod native;
pub mod rt;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use backend::{KernelArch, MAX_MOCK_CAPS, MockKernelBackend, RawKernelBackend, SyscallFrame};
pub use cap::{
    BorrowedCap, CAP_RIGHT_CLOSE, CAP_RIGHT_CTRL, CAP_RIGHT_MAP, CAP_RIGHT_READ, CAP_RIGHT_WRITE,
    CAP_RIGHTS_ALL, CapId, CapKind, CapRights, OwnedCap,
};
pub use error::{
    EACCES, EBADF, EINVAL, EIO, ENOENT, ENOMEM, ENOSYS, EOVERFLOW, EPERM, ElysiaError,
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
