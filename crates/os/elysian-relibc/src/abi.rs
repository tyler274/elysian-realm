//! `elysian-relibc` ABI v1 symbol contract and Linux `x86_64`/`aarch64`
//! POSIX syscall marshalling (`__errno_location` + `-4095..=-1` decoding).

/// Frozen ABI version matching `nix/profiles/zero-c-eyra.toml`.
pub const RELIBC_ABI_VERSION: u32 = 1;

/// Exact 17/17 required symbols matching `[relibc_contract].required_symbols`
/// in `nix/profiles/zero-c-eyra.toml` (order preserved verbatim).
pub const REQUIRED_RELIBC_SYMBOLS: [&str; 17] = [
    "_start",
    "__errno_location",
    "openat",
    "read",
    "write",
    "lseek",
    "fstat",
    "close",
    "mmap",
    "munmap",
    "mprotect",
    "madvise",
    "clock_gettime",
    "sigaction",
    "sigprocmask",
    "clone",
    "futex",
];

/// Lowest negative value recognized by the Linux kernel ABI as `-errno` (`-4095`).
pub const LINUX_MAX_ERRNO: isize = 4095;

/// Common POSIX errno constants returned by `elysian-relibc`.
pub mod errno {
    /// Operation not permitted.
    pub const EPERM: i32 = 1;
    /// Try again / would block.
    pub const EAGAIN: i32 = 11;
    /// Out of memory.
    pub const ENOMEM: i32 = 12;
    /// Device or resource busy.
    pub const EBUSY: i32 = 16;
    /// Invalid argument.
    pub const EINVAL: i32 = 22;
    /// Function not implemented.
    pub const ENOSYS: i32 = 38;
    /// Value too large for defined data type.
    pub const EOVERFLOW: i32 = 75;
}

/// Target architecture for syscall number translation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallArch {
    /// Linux `x86_64` ABI (`syscall` instruction).
    X86_64,
    /// Linux `aarch64` ABI (`svc #0` instruction).
    Aarch64,
}

/// Symbolic POSIX syscalls required by `elysian-relibc` ABI v1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysNr {
    /// `openat(2)`.
    OpenAt,
    /// `read(2)`.
    Read,
    /// `write(2)`.
    Write,
    /// `lseek(2)`.
    Lseek,
    /// `fstat(2)`.
    Fstat,
    /// `close(2)`.
    Close,
    /// `mmap(2)`.
    Mmap,
    /// `munmap(2)`.
    Munmap,
    /// `mprotect(2)`.
    Mprotect,
    /// `madvise(2)`.
    Madvise,
    /// `clock_gettime(2)`.
    ClockGettime,
    /// `rt_sigaction(2)`.
    RtSigaction,
    /// `rt_sigprocmask(2)`.
    RtSigprocmask,
    /// `clone(2)`.
    Clone,
    /// `futex(2)`.
    Futex,
}

impl SysNr {
    /// Returns the exact Linux syscall number for `arch`.
    #[must_use]
    pub const fn number(self, arch: SyscallArch) -> u64 {
        match (arch, self) {
            // x86_64 (arch/x86/entry/syscalls/syscall_64.tbl)
            (SyscallArch::X86_64, Self::Read) => 0,
            (SyscallArch::X86_64, Self::Write) => 1,
            (SyscallArch::X86_64, Self::Close) => 3,
            (SyscallArch::X86_64, Self::Fstat) => 5,
            (SyscallArch::X86_64, Self::Lseek) => 8,
            (SyscallArch::X86_64, Self::Mmap) => 9,
            (SyscallArch::X86_64, Self::Mprotect) => 10,
            (SyscallArch::X86_64, Self::Munmap) => 11,
            (SyscallArch::X86_64, Self::RtSigaction) => 13,
            (SyscallArch::X86_64, Self::RtSigprocmask) => 14,
            (SyscallArch::X86_64, Self::Madvise) => 28,
            (SyscallArch::X86_64, Self::Clone) => 56,
            (SyscallArch::X86_64, Self::Futex) => 202,
            (SyscallArch::X86_64, Self::ClockGettime) => 228,
            (SyscallArch::X86_64, Self::OpenAt) => 257,
            // aarch64 / asm-generic (include/uapi/asm-generic/unistd.h)
            (SyscallArch::Aarch64, Self::OpenAt) => 56,
            (SyscallArch::Aarch64, Self::Close) => 57,
            (SyscallArch::Aarch64, Self::Lseek) => 62,
            (SyscallArch::Aarch64, Self::Read) => 63,
            (SyscallArch::Aarch64, Self::Write) => 64,
            (SyscallArch::Aarch64, Self::Fstat) => 80,
            (SyscallArch::Aarch64, Self::Futex) => 98,
            (SyscallArch::Aarch64, Self::ClockGettime) => 113,
            (SyscallArch::Aarch64, Self::RtSigaction) => 134,
            (SyscallArch::Aarch64, Self::RtSigprocmask) => 135,
            (SyscallArch::Aarch64, Self::Clone) => 220,
            (SyscallArch::Aarch64, Self::Munmap) => 215,
            (SyscallArch::Aarch64, Self::Mmap) => 222,
            (SyscallArch::Aarch64, Self::Mprotect) => 226,
            (SyscallArch::Aarch64, Self::Madvise) => 233,
        }
    }
}

/// Linux `v7.4` extended syscalls used by hardened `elysian-relibc` workloads
/// (`io_uring`, `landlock`, `pidfd`, `clone3`, `openat2`, `memfd_secret`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linux74SysNr {
    /// `pidfd_send_signal(2)`.
    PidfdSendSignal,
    /// `io_uring_setup(2)`.
    IoUringSetup,
    /// `io_uring_enter(2)`.
    IoUringEnter,
    /// `io_uring_register(2)`.
    IoUringRegister,
    /// `pidfd_open(2)`.
    PidfdOpen,
    /// `clone3(2)`.
    Clone3,
    /// `openat2(2)`.
    Openat2,
    /// `pidfd_getfd(2)`.
    PidfdGetfd,
    /// `landlock_create_ruleset(2)`.
    LandlockCreateRuleset,
    /// `landlock_add_rule(2)`.
    LandlockAddRule,
    /// `landlock_restrict_self(2)`.
    LandlockRestrictSelf,
    /// `memfd_secret(2)`.
    MemfdSecret,
}

impl Linux74SysNr {
    /// Returns the exact Linux `v7.4` syscall number for `arch`.
    /// Note: numbers 424..=447 are unified across `x86_64` and `aarch64` (`asm-generic`).
    #[must_use]
    pub const fn number(self, _arch: SyscallArch) -> u64 {
        match self {
            Self::PidfdSendSignal => 424,
            Self::IoUringSetup => 425,
            Self::IoUringEnter => 426,
            Self::IoUringRegister => 427,
            Self::PidfdOpen => 434,
            Self::Clone3 => 435,
            Self::Openat2 => 437,
            Self::PidfdGetfd => 438,
            Self::LandlockCreateRuleset => 444,
            Self::LandlockAddRule => 445,
            Self::LandlockRestrictSelf => 446,
            Self::MemfdSecret => 447,
        }
    }
}

/// Linux `PROT_READ` (`mmap(2)` / `mprotect(2)`).
pub const PROT_READ: u32 = 0x1;
/// Linux `PROT_WRITE` (`mmap(2)` / `mprotect(2)`).
pub const PROT_WRITE: u32 = 0x2;
/// Linux `PROT_EXEC` (`mmap(2)` / `mprotect(2)`).
pub const PROT_EXEC: u32 = 0x4;
/// Supported Linux `PROT_*` bitmask for strict W^X validation.
pub const PROT_VALID_MASK: u32 = PROT_READ | PROT_WRITE | PROT_EXEC;

/// Validates `mmap`/`mprotect` protection bits, enforcing strict W^X (denying
/// simultaneous `PROT_WRITE | PROT_EXEC` with `EPERM`) and rejecting unknown bits
/// with `EINVAL`.
#[inline]
pub const fn validate_v74_mmap_prot(prot: u32) -> Result<u32, i32> {
    if (prot & !PROT_VALID_MASK) != 0 {
        return Err(errno::EINVAL);
    }
    if (prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) {
        return Err(errno::EPERM);
    }
    Ok(prot)
}

/// Six-register POSIX syscall argument frame (`rdi..r9` on `x86_64`, `x0..x5` on `aarch64`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyscallFrame {
    /// Syscall number.
    pub nr: u64,
    /// Arguments `a0..a5`.
    pub args: [usize; 6],
}

impl SyscallFrame {
    /// Constructs a syscall frame for `arch` and `sys`.
    #[must_use]
    pub const fn new(arch: SyscallArch, sys: SysNr, args: [usize; 6]) -> Self {
        Self {
            nr: sys.number(arch),
            args,
        }
    }
}

/// Decodes a raw Linux syscall return value into `Ok(usize)` or `Err(errno)`.
///
/// Exactly matches the Linux ABI rule: values in `-4095..=-1` represent
/// `-errno`; every other bit pattern (including valid high user addresses like
/// `mmap` returns above `2^63` or `-4096`) is returned verbatim as `Ok`.
#[inline]
pub const fn decode_syscall_ret(raw: isize) -> Result<usize, i32> {
    if raw >= -LINUX_MAX_ERRNO && raw < 0 {
        Err((-raw) as i32)
    } else {
        Ok(raw as usize)
    }
}

/// Safe per-thread `errno` slot backing `__errno_location`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelibcErrno {
    value: i32,
}

impl RelibcErrno {
    /// Creates a zero-initialized errno slot.
    #[must_use]
    pub const fn new() -> Self {
        Self { value: 0 }
    }

    /// Reads the current `errno` value.
    #[must_use]
    pub const fn get(&self) -> i32 {
        self.value
    }

    /// Writes `errno` (only non-negative values accepted).
    pub fn set(&mut self, err: i32) {
        self.value = if err >= 0 { err } else { errno::EINVAL };
    }

    /// Clears `errno` back to `0`.
    pub fn clear(&mut self) {
        self.value = 0;
    }

    /// Translates a raw Linux syscall return value into C-ABI `isize`, updating
    /// `self` and returning `-1` only when `raw` is in `-4095..=-1`.
    pub fn capture_c_ret(&mut self, raw: isize) -> isize {
        match decode_syscall_ret(raw) {
            Ok(v) => v as isize,
            Err(e) => {
                self.value = e;
                -1
            }
        }
    }
}

/// Contract mismatch error when validating exported symbols against ABI v1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingSymbolError {
    /// Index in [`REQUIRED_RELIBC_SYMBOLS`] that was absent.
    pub index: usize,
    /// Name of the missing required symbol.
    pub symbol: &'static str,
}

const ALL_REQUIRED_SYMBOLS_MASK: u32 = (1u32 << REQUIRED_RELIBC_SYMBOLS.len()) - 1;

/// Maps an exported symbol name to its bit in [`REQUIRED_RELIBC_SYMBOLS`].
#[inline]
fn required_symbol_bit(sym: &str) -> u32 {
    match sym.len() {
        4 => match sym {
            "read" => 1 << 3,
            "mmap" => 1 << 8,
            _ => 0,
        },
        5 => match sym {
            "write" => 1 << 4,
            "lseek" => 1 << 5,
            "fstat" => 1 << 6,
            "close" => 1 << 7,
            "clone" => 1 << 15,
            "futex" => 1 << 16,
            _ => 0,
        },
        6 => match sym {
            "_start" => 1 << 0,
            "openat" => 1 << 2,
            "munmap" => 1 << 9,
            _ => 0,
        },
        7 => match sym {
            "madvise" => 1 << 11,
            _ => 0,
        },
        8 => match sym {
            "mprotect" => 1 << 10,
            _ => 0,
        },
        9 => match sym {
            "sigaction" => 1 << 13,
            _ => 0,
        },
        11 => match sym {
            "sigprocmask" => 1 << 14,
            _ => 0,
        },
        13 => match sym {
            "clock_gettime" => 1 << 12,
            _ => 0,
        },
        16 => match sym {
            "__errno_location" => 1 << 1,
            _ => 0,
        },
        _ => 0,
    }
}

/// Verifies that `exported` contains every symbol in [`REQUIRED_RELIBC_SYMBOLS`]
/// in a single pass with early exit once all required bits are observed.
pub fn verify_symbol_contract(exported: &[&str]) -> Result<(), MissingSymbolError> {
    let mut seen = 0u32;
    for &sym in exported {
        seen |= required_symbol_bit(sym);
        if seen == ALL_REQUIRED_SYMBOLS_MASK {
            return Ok(());
        }
    }
    let index = (!seen).trailing_zeros() as usize;
    Err(MissingSymbolError {
        index,
        symbol: REQUIRED_RELIBC_SYMBOLS[index],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syscall_numbers_and_errno_decoding() {
        assert_eq!(SysNr::OpenAt.number(SyscallArch::X86_64), 257);
        assert_eq!(SysNr::Futex.number(SyscallArch::X86_64), 202);
        assert_eq!(SysNr::OpenAt.number(SyscallArch::Aarch64), 56);
        assert_eq!(SysNr::Futex.number(SyscallArch::Aarch64), 98);
        assert_eq!(SysNr::Mmap.number(SyscallArch::Aarch64), 222);

        let mut e = RelibcErrno::new();
        assert_eq!(e.capture_c_ret(0), 0);
        assert_eq!(e.get(), 0);
        assert_eq!(e.capture_c_ret(-(errno::EINVAL as isize)), -1);
        assert_eq!(e.get(), errno::EINVAL);
        assert_eq!(decode_syscall_ret(-4095), Err(4095));
        assert_eq!(decode_syscall_ret(-4096), Ok((-4096isize) as usize));
        assert_eq!(verify_symbol_contract(&REQUIRED_RELIBC_SYMBOLS), Ok(()));
        assert!(verify_symbol_contract(&["_start"]).is_err());
        assert_eq!(
            verify_symbol_contract(&["_start"]),
            Err(MissingSymbolError {
                index: 1,
                symbol: "__errno_location",
            })
        );
        // Verify bitmask lookup agrees with REQUIRED_RELIBC_SYMBOLS index order
        // and every single-symbol omission reports the exact lowest missing index.
        for (i, &sym) in REQUIRED_RELIBC_SYMBOLS.iter().enumerate() {
            assert_eq!(required_symbol_bit(sym), 1u32 << i);
            let mut syms = REQUIRED_RELIBC_SYMBOLS;
            syms[i] = "unrelated_symbol";
            assert_eq!(
                verify_symbol_contract(&syms),
                Err(MissingSymbolError {
                    index: i,
                    symbol: sym,
                })
            );
        }

        // Linux v7.4 unified syscall numbers (424..=447).
        assert_eq!(Linux74SysNr::IoUringSetup.number(SyscallArch::X86_64), 425);
        assert_eq!(
            Linux74SysNr::LandlockCreateRuleset.number(SyscallArch::Aarch64),
            444
        );
        assert_eq!(Linux74SysNr::MemfdSecret.number(SyscallArch::X86_64), 447);

        // Strict W^X mmap/mprotect validation.
        assert_eq!(validate_v74_mmap_prot(PROT_READ), Ok(PROT_READ));
        assert_eq!(
            validate_v74_mmap_prot(PROT_READ | PROT_WRITE),
            Ok(PROT_READ | PROT_WRITE)
        );
        assert_eq!(
            validate_v74_mmap_prot(PROT_READ | PROT_EXEC),
            Ok(PROT_READ | PROT_EXEC)
        );
        assert_eq!(
            validate_v74_mmap_prot(PROT_WRITE | PROT_EXEC),
            Err(errno::EPERM)
        );
        assert_eq!(validate_v74_mmap_prot(1 << 8), Err(errno::EINVAL));
    }
}
