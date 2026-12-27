//! Structured Linux 7.4+ syscall builders (`io_uring` 7.4+, `pidfd`, `clone3`,
//! `openat2`, `statmount`, `futex_waitv`, `rseq`, `userfaultfd`, `mseal`,
//! and `landlock` v6+).

use crate::backend::{KernelArch, SyscallFrame};
use crate::error::ElysiaError;

/// Maximum `io_uring` submission queue entries allowed per ring setup.
pub const IOURING_MAX_ENTRIES: u32 = 32_768;
/// Maximum `futex_waitv` entries in one batched wait call.
pub const FUTEX_WAITV_MAX: u32 = 128;
/// Landlock ABI version targeted by this module.
pub const LANDLOCK_ABI_V6: u32 = 6;

/// `io_uring` setup flag enabling deferred taskrun execution.
pub const IORING_SETUP_DEFER_TASKRUN: u32 = 1 << 13;
/// `io_uring` opcode for zero-copy send (`SEND_ZC`).
pub const IORING_OP_SEND_ZC: u8 = 47;
/// `io_uring` opcode for zero-copy receive (`RECV_ZC`).
pub const IORING_OP_RECV_ZC: u8 = 55;
/// `io_uring` opcode for futex wait (`IORING_OP_FUTEX_WAIT`).
pub const IORING_OP_FUTEX_WAIT: u8 = 50;
/// `io_uring` opcode for futex wake (`IORING_OP_FUTEX_WAKE`).
pub const IORING_OP_FUTEX_WAKE: u8 = 51;

/// Modern Linux 7.4+ syscall identifiers mapped per architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linux74Syscall {
    /// `io_uring_setup` (425).
    IoUringSetup,
    /// `pidfd_open` (434).
    PidfdOpen,
    /// `clone3` (435).
    Clone3,
    /// `openat2` (437).
    Openat2,
    /// `landlock_create_ruleset` (444).
    LandlockCreateRuleset,
    /// `futex_waitv` (449).
    FutexWaitv,
    /// `statmount` (457).
    Statmount,
    /// `mseal` (462).
    Mseal,
    /// `userfaultfd` (x86_64: 323, aarch64: 282).
    UserfaultFd,
    /// `rseq` (x86_64: 334, aarch64: 293).
    Rseq,
}

impl Linux74Syscall {
    /// Returns the architecture-specific syscall number.
    pub const fn nr(self, arch: KernelArch) -> u64 {
        match (self, arch) {
            (Self::IoUringSetup, _) => 425,
            (Self::PidfdOpen, _) => 434,
            (Self::Clone3, _) => 435,
            (Self::Openat2, _) => 437,
            (Self::LandlockCreateRuleset, _) => 444,
            (Self::FutexWaitv, _) => 449,
            (Self::Statmount, _) => 457,
            (Self::Mseal, _) => 462,
            (Self::UserfaultFd, KernelArch::X86_64) => 323,
            (Self::UserfaultFd, KernelArch::Aarch64) => 282,
            (Self::Rseq, KernelArch::X86_64) => 334,
            (Self::Rseq, KernelArch::Aarch64) => 293,
        }
    }
}

/// Builds a validated `io_uring_setup` syscall frame.
pub const fn build_io_uring_setup(
    arch: KernelArch,
    entries: u32,
    flags: u32,
) -> Result<SyscallFrame, ElysiaError> {
    if entries == 0 || !entries.is_power_of_two() || entries > IOURING_MAX_ENTRIES {
        return Err(ElysiaError::einval());
    }
    Ok(SyscallFrame::new(
        Linux74Syscall::IoUringSetup.nr(arch),
        [entries as u64, flags as u64, 0, 0, 0, 0],
    ))
}

/// Builds a validated `futex_waitv` syscall frame.
pub const fn build_futex_waitv(
    arch: KernelArch,
    waiters_ptr: u64,
    nr_futexes: u32,
    flags: u32,
) -> Result<SyscallFrame, ElysiaError> {
    if waiters_ptr == 0 || nr_futexes == 0 || nr_futexes > FUTEX_WAITV_MAX || flags != 0 {
        return Err(ElysiaError::einval());
    }
    Ok(SyscallFrame::new(
        Linux74Syscall::FutexWaitv.nr(arch),
        [waiters_ptr, nr_futexes as u64, flags as u64, 0, 0, 0],
    ))
}

/// Builds a validated `mseal` syscall frame enforcing non-empty overflow-free bounds.
pub const fn build_mseal(
    arch: KernelArch,
    addr: u64,
    len: u64,
    flags: u64,
) -> Result<SyscallFrame, ElysiaError> {
    if len == 0 || (addr & 4095) != 0 || (len & 4095) != 0 || flags != 0 {
        return Err(ElysiaError::einval());
    }
    if addr.checked_add(len).is_none() {
        return Err(ElysiaError::eoverflow());
    }
    Ok(SyscallFrame::new(
        Linux74Syscall::Mseal.nr(arch),
        [addr, len, flags, 0, 0, 0],
    ))
}

/// Builds a validated `pidfd_open` syscall frame.
pub const fn build_pidfd_open(
    arch: KernelArch,
    pid: u32,
    flags: u32,
) -> Result<SyscallFrame, ElysiaError> {
    if pid == 0 {
        return Err(ElysiaError::einval());
    }
    Ok(SyscallFrame::new(
        Linux74Syscall::PidfdOpen.nr(arch),
        [pid as u64, flags as u64, 0, 0, 0, 0],
    ))
}

/// Builds a validated `landlock_create_ruleset` ABI v6+ frame.
pub const fn build_landlock_create(
    arch: KernelArch,
    abi_version: u32,
    attr_ptr: u64,
    size: u64,
) -> Result<SyscallFrame, ElysiaError> {
    if abi_version < LANDLOCK_ABI_V6 || attr_ptr == 0 || size == 0 {
        return Err(ElysiaError::einval());
    }
    Ok(SyscallFrame::new(
        Linux74Syscall::LandlockCreateRuleset.nr(arch),
        [attr_ptr, size, 0, 0, 0, 0],
    ))
}

/// Builds frames for `clone3`, `openat2`, `statmount`, `rseq`, or `userfaultfd`.
pub const fn build_modern_frame(
    arch: KernelArch,
    syscall: Linux74Syscall,
    args: [u64; 6],
) -> SyscallFrame {
    SyscallFrame::new(syscall.nr(arch), args)
}
