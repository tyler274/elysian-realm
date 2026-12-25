//! Condition-flag liveness analysis (`EFLAGS <-> NZCV`) and fail-closed
//! Linux / Darwin syscall thunk marshaler (`DAB-285`).

/// `x86_64` arithmetic status flag bitmasks.
pub const X86_FLAG_CF: u8 = 1 << 0;
/// `x86_64` parity flag (`PF`, software-emulated on ARM64).
pub const X86_FLAG_PF: u8 = 1 << 1;
/// `x86_64` auxiliary carry flag (`AF`, software-emulated on ARM64).
pub const X86_FLAG_AF: u8 = 1 << 2;
/// `x86_64` zero flag (`ZF`).
pub const X86_FLAG_ZF: u8 = 1 << 3;
/// `x86_64` sign flag (`SF`).
pub const X86_FLAG_SF: u8 = 1 << 4;
/// `x86_64` overflow flag (`OF`).
pub const X86_FLAG_OF: u8 = 1 << 5;

/// `ARM64` `NZCV` condition flag bitmasks.
pub const ARM64_FLAG_N: u8 = 1 << 0;
/// `ARM64` zero flag (`Z`).
pub const ARM64_FLAG_Z: u8 = 1 << 1;
/// `ARM64` carry flag (`C`).
pub const ARM64_FLAG_C: u8 = 1 << 2;
/// `ARM64` overflow flag (`V`).
pub const ARM64_FLAG_V: u8 = 1 << 3;

/// Per-instruction condition-flag read/write summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagEffect {
    /// Bitmask of flags read by this instruction.
    pub reads: u8,
    /// Bitmask of flags unconditionally overwritten by this instruction.
    pub writes: u8,
}

/// Computes the bitmask of flags live on entry to `effects` using backwards
/// liveness propagation (`live_in = reads | (live_out & !writes)`).
#[must_use]
pub fn compute_live_flags(effects: &[FlagEffect], live_on_exit: u8) -> u8 {
    let mut live = live_on_exit;
    let mut i = effects.len();
    while i > 0 {
        i -= 1;
        let e = effects[i];
        live = e.reads | (live & !e.writes);
    }
    live
}

/// Maps `x86_64` `CF/ZF/SF/OF` bits to ARM64 `NZCV` and reports whether
/// software flag synthesis is needed (`PF` or `AF` live).
#[inline]
#[must_use]
pub const fn x86_flags_to_arm64_nzcv(x86_mask: u8) -> (u8, bool) {
    let mut nzcv = 0u8;
    if (x86_mask & X86_FLAG_SF) != 0 {
        nzcv |= ARM64_FLAG_N;
    }
    if (x86_mask & X86_FLAG_ZF) != 0 {
        nzcv |= ARM64_FLAG_Z;
    }
    if (x86_mask & X86_FLAG_CF) != 0 {
        nzcv |= ARM64_FLAG_C;
    }
    if (x86_mask & X86_FLAG_OF) != 0 {
        nzcv |= ARM64_FLAG_V;
    }
    let needs_sw_pf_af = (x86_mask & (X86_FLAG_PF | X86_FLAG_AF)) != 0;
    (nzcv, needs_sw_pf_af)
}

/// Maps ARM64 `NZCV` bits to `x86_64` `CF/ZF/SF/OF`.
#[inline]
#[must_use]
pub const fn arm64_nzcv_to_x86_flags(nzcv: u8) -> u8 {
    let mut out = 0u8;
    if (nzcv & ARM64_FLAG_N) != 0 {
        out |= X86_FLAG_SF;
    }
    if (nzcv & ARM64_FLAG_Z) != 0 {
        out |= X86_FLAG_ZF;
    }
    if (nzcv & ARM64_FLAG_C) != 0 {
        out |= X86_FLAG_CF;
    }
    if (nzcv & ARM64_FLAG_V) != 0 {
        out |= X86_FLAG_OF;
    }
    out
}

/// Syscall ABI family for Linux / Darwin thunk marshaling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallAbi {
    /// Linux `x86_64` (`syscall`, negative errno return).
    LinuxX86_64,
    /// Linux `aarch64` (`svc #0`, negative errno return).
    LinuxArm64,
    /// Darwin `x86_64` (`SYSCALL_CLASS_UNIX = 0x200_0000`, `CF=1` on error).
    DarwinX86_64,
    /// Darwin `arm64` (`svc #0x80`, `C=1` on error).
    DarwinArm64,
}

impl SyscallAbi {
    /// Returns `true` when this ABI signals errors via positive errno + carry flag.
    #[inline]
    #[must_use]
    pub const fn uses_carry_errno(self) -> bool {
        matches!(self, Self::DarwinX86_64 | Self::DarwinArm64)
    }
}

/// Canonical OS-neutral syscall subset marshaled across Linux and Darwin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalSyscall {
    /// `read(fd, buf, count)`.
    Read,
    /// `write(fd, buf, count)`.
    Write,
    /// `openat(dirfd, path, flags, mode)`.
    OpenAt,
    /// `close(fd)`.
    Close,
    /// `mmap(addr, len, prot, flags, fd, offset)`.
    Mmap,
    /// `mprotect(addr, len, prot)`.
    Mprotect,
    /// `munmap(addr, len)`.
    Munmap,
    /// `exit(status)`.
    Exit,
    /// `getpid()`.
    GetPid,
    /// `clock_gettime(clk_id, tp)`.
    ClockGettime,
}

/// `PROT_WRITE` flag used for strict `W^X` syscall marshaling checks.
pub const PROT_WRITE: u64 = 0x2;
/// `PROT_EXEC` flag used for strict `W^X` syscall marshaling checks.
pub const PROT_EXEC: u64 = 0x4;

/// Darwin BSD syscall class offset (`SYSCALL_CLASS_UNIX << 24`).
pub const DARWIN_UNIX_SYSCALL_BASE: u64 = 0x0200_0000;

/// Fail-closed syscall thunk error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallError {
    /// Syscall number is unknown or unsupported for the source ABI.
    UnsupportedSyscall,
    /// `mmap`/`mprotect` requested simultaneous `PROT_WRITE | PROT_EXEC`.
    WxViolation,
}

/// Encodes a [`CanonicalSyscall`] into the numeric ID for `abi`.
#[inline]
#[must_use]
pub const fn marshal_syscall_number(abi: SyscallAbi, sc: CanonicalSyscall) -> u64 {
    match (abi, sc) {
        (SyscallAbi::LinuxX86_64, CanonicalSyscall::Read) => 0,
        (SyscallAbi::LinuxX86_64, CanonicalSyscall::Write) => 1,
        (SyscallAbi::LinuxX86_64, CanonicalSyscall::OpenAt) => 257,
        (SyscallAbi::LinuxX86_64, CanonicalSyscall::Close) => 3,
        (SyscallAbi::LinuxX86_64, CanonicalSyscall::Mmap) => 9,
        (SyscallAbi::LinuxX86_64, CanonicalSyscall::Mprotect) => 10,
        (SyscallAbi::LinuxX86_64, CanonicalSyscall::Munmap) => 11,
        (SyscallAbi::LinuxX86_64, CanonicalSyscall::Exit) => 60,
        (SyscallAbi::LinuxX86_64, CanonicalSyscall::GetPid) => 39,
        (SyscallAbi::LinuxX86_64, CanonicalSyscall::ClockGettime) => 228,

        (SyscallAbi::LinuxArm64, CanonicalSyscall::Read) => 63,
        (SyscallAbi::LinuxArm64, CanonicalSyscall::Write) => 64,
        (SyscallAbi::LinuxArm64, CanonicalSyscall::OpenAt) => 56,
        (SyscallAbi::LinuxArm64, CanonicalSyscall::Close) => 57,
        (SyscallAbi::LinuxArm64, CanonicalSyscall::Mmap) => 222,
        (SyscallAbi::LinuxArm64, CanonicalSyscall::Mprotect) => 226,
        (SyscallAbi::LinuxArm64, CanonicalSyscall::Munmap) => 215,
        (SyscallAbi::LinuxArm64, CanonicalSyscall::Exit) => 93,
        (SyscallAbi::LinuxArm64, CanonicalSyscall::GetPid) => 172,
        (SyscallAbi::LinuxArm64, CanonicalSyscall::ClockGettime) => 113,

        (SyscallAbi::DarwinX86_64, CanonicalSyscall::Read) => DARWIN_UNIX_SYSCALL_BASE + 3,
        (SyscallAbi::DarwinX86_64, CanonicalSyscall::Write) => DARWIN_UNIX_SYSCALL_BASE + 4,
        (SyscallAbi::DarwinX86_64, CanonicalSyscall::OpenAt) => DARWIN_UNIX_SYSCALL_BASE + 463,
        (SyscallAbi::DarwinX86_64, CanonicalSyscall::Close) => DARWIN_UNIX_SYSCALL_BASE + 6,
        (SyscallAbi::DarwinX86_64, CanonicalSyscall::Mmap) => DARWIN_UNIX_SYSCALL_BASE + 197,
        (SyscallAbi::DarwinX86_64, CanonicalSyscall::Mprotect) => DARWIN_UNIX_SYSCALL_BASE + 74,
        (SyscallAbi::DarwinX86_64, CanonicalSyscall::Munmap) => DARWIN_UNIX_SYSCALL_BASE + 73,
        (SyscallAbi::DarwinX86_64, CanonicalSyscall::Exit) => DARWIN_UNIX_SYSCALL_BASE + 1,
        (SyscallAbi::DarwinX86_64, CanonicalSyscall::GetPid) => DARWIN_UNIX_SYSCALL_BASE + 20,
        (SyscallAbi::DarwinX86_64, CanonicalSyscall::ClockGettime) => {
            DARWIN_UNIX_SYSCALL_BASE + 116
        }

        (SyscallAbi::DarwinArm64, CanonicalSyscall::Read) => 3,
        (SyscallAbi::DarwinArm64, CanonicalSyscall::Write) => 4,
        (SyscallAbi::DarwinArm64, CanonicalSyscall::OpenAt) => 463,
        (SyscallAbi::DarwinArm64, CanonicalSyscall::Close) => 6,
        (SyscallAbi::DarwinArm64, CanonicalSyscall::Mmap) => 197,
        (SyscallAbi::DarwinArm64, CanonicalSyscall::Mprotect) => 74,
        (SyscallAbi::DarwinArm64, CanonicalSyscall::Munmap) => 73,
        (SyscallAbi::DarwinArm64, CanonicalSyscall::Exit) => 1,
        (SyscallAbi::DarwinArm64, CanonicalSyscall::GetPid) => 20,
        (SyscallAbi::DarwinArm64, CanonicalSyscall::ClockGettime) => 116,
    }
}

/// Decodes a raw syscall number from `abi`, failing closed on unknown values.
pub const fn unmarshal_syscall_number(
    abi: SyscallAbi,
    raw: u64,
) -> Result<CanonicalSyscall, SyscallError> {
    match (abi, raw) {
        (SyscallAbi::LinuxX86_64, 0)
        | (SyscallAbi::LinuxArm64, 63)
        | (SyscallAbi::DarwinArm64, 3) => Ok(CanonicalSyscall::Read),
        (SyscallAbi::LinuxX86_64, 1)
        | (SyscallAbi::LinuxArm64, 64)
        | (SyscallAbi::DarwinArm64, 4) => Ok(CanonicalSyscall::Write),
        (SyscallAbi::LinuxX86_64, 257)
        | (SyscallAbi::LinuxArm64, 56)
        | (SyscallAbi::DarwinArm64, 463) => Ok(CanonicalSyscall::OpenAt),
        (SyscallAbi::LinuxX86_64, 3)
        | (SyscallAbi::LinuxArm64, 57)
        | (SyscallAbi::DarwinArm64, 6) => Ok(CanonicalSyscall::Close),
        (SyscallAbi::LinuxX86_64, 9)
        | (SyscallAbi::LinuxArm64, 222)
        | (SyscallAbi::DarwinArm64, 197) => Ok(CanonicalSyscall::Mmap),
        (SyscallAbi::LinuxX86_64, 10)
        | (SyscallAbi::LinuxArm64, 226)
        | (SyscallAbi::DarwinArm64, 74) => Ok(CanonicalSyscall::Mprotect),
        (SyscallAbi::LinuxX86_64, 11)
        | (SyscallAbi::LinuxArm64, 215)
        | (SyscallAbi::DarwinArm64, 73) => Ok(CanonicalSyscall::Munmap),
        (SyscallAbi::LinuxX86_64, 60)
        | (SyscallAbi::LinuxArm64, 93)
        | (SyscallAbi::DarwinArm64, 1) => Ok(CanonicalSyscall::Exit),
        (SyscallAbi::LinuxX86_64, 39)
        | (SyscallAbi::LinuxArm64, 172)
        | (SyscallAbi::DarwinArm64, 20) => Ok(CanonicalSyscall::GetPid),
        (SyscallAbi::LinuxX86_64, 228)
        | (SyscallAbi::LinuxArm64, 113)
        | (SyscallAbi::DarwinArm64, 116) => Ok(CanonicalSyscall::ClockGettime),
        (SyscallAbi::DarwinX86_64, n) => match n.checked_sub(DARWIN_UNIX_SYSCALL_BASE) {
            Some(3) => Ok(CanonicalSyscall::Read),
            Some(4) => Ok(CanonicalSyscall::Write),
            Some(463) => Ok(CanonicalSyscall::OpenAt),
            Some(6) => Ok(CanonicalSyscall::Close),
            Some(197) => Ok(CanonicalSyscall::Mmap),
            Some(74) => Ok(CanonicalSyscall::Mprotect),
            Some(73) => Ok(CanonicalSyscall::Munmap),
            Some(1) => Ok(CanonicalSyscall::Exit),
            Some(20) => Ok(CanonicalSyscall::GetPid),
            Some(116) => Ok(CanonicalSyscall::ClockGettime),
            _ => Err(SyscallError::UnsupportedSyscall),
        },
        _ => Err(SyscallError::UnsupportedSyscall),
    }
}

/// Canonical 6-argument syscall register frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyscallFrame {
    /// Syscall ABI family for `num`.
    pub abi: SyscallAbi,
    /// ABI-encoded syscall number.
    pub num: u64,
    /// Arguments in canonical order (`rdi,rsi,rdx,r10,r8,r9` <-> `x0..x5`).
    pub args: [u64; 6],
}

/// Translates `src` into `dst_abi`, rejecting unknown syscalls and any `W+X`
/// `mmap`/`mprotect` request.
pub const fn marshal_syscall_frame(
    src: SyscallFrame,
    dst_abi: SyscallAbi,
) -> Result<SyscallFrame, SyscallError> {
    let sc = match unmarshal_syscall_number(src.abi, src.num) {
        Ok(sc) => sc,
        Err(e) => return Err(e),
    };
    let prot_arg = match sc {
        CanonicalSyscall::Mmap | CanonicalSyscall::Mprotect => Some(src.args[2]),
        _ => None,
    };
    if let Some(prot) = prot_arg
        && (prot & PROT_WRITE) != 0
        && (prot & PROT_EXEC) != 0
    {
        return Err(SyscallError::WxViolation);
    }
    Ok(SyscallFrame {
        abi: dst_abi,
        num: marshal_syscall_number(dst_abi, sc),
        args: src.args,
    })
}

/// Translates a syscall return value and error-flag between Linux (`-errno`)
/// and Darwin (`+errno`, `CF/C = 1`).
#[inline]
#[must_use]
pub const fn translate_errno_return(
    src_abi: SyscallAbi,
    dst_abi: SyscallAbi,
    raw_ret: i64,
    src_carry_err: bool,
) -> (i64, bool) {
    let is_err = if src_abi.uses_carry_errno() {
        src_carry_err
    } else {
        raw_ret < 0 && raw_ret >= -4095
    };
    if !is_err {
        return (raw_ret, false);
    }
    let pos_errno = if src_abi.uses_carry_errno() {
        raw_ret
    } else {
        raw_ret.saturating_neg()
    };
    if dst_abi.uses_carry_errno() {
        (pos_errno, true)
    } else {
        (pos_errno.saturating_neg(), false)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn flag_liveness_and_nzcv_roundtrip() {
        let seq = [
            FlagEffect {
                reads: 0,
                writes: X86_FLAG_ZF | X86_FLAG_SF | X86_FLAG_CF | X86_FLAG_OF,
            },
            FlagEffect {
                reads: X86_FLAG_ZF,
                writes: X86_FLAG_CF,
            },
        ];
        // On entry to instr 0, all four written flags are dead (killed by instr 0).
        // Between instr 0 and instr 1, only ZF is live.
        assert_eq!(compute_live_flags(&seq, X86_FLAG_CF), 0);
        assert_eq!(compute_live_flags(&seq, X86_FLAG_PF), X86_FLAG_PF);
        assert_eq!(compute_live_flags(&seq[1..], 0), X86_FLAG_ZF);
        let (nzcv, sw) = x86_flags_to_arm64_nzcv(X86_FLAG_ZF | X86_FLAG_PF);
        assert_eq!(nzcv, ARM64_FLAG_Z);
        assert!(sw);
        assert_eq!(
            arm64_nzcv_to_x86_flags(ARM64_FLAG_N | ARM64_FLAG_Z | ARM64_FLAG_C | ARM64_FLAG_V),
            X86_FLAG_SF | X86_FLAG_ZF | X86_FLAG_CF | X86_FLAG_OF
        );
    }

    #[test]
    fn syscall_marshal_roundtrip_wx_guard_and_errno() {
        let f = SyscallFrame {
            abi: SyscallAbi::LinuxX86_64,
            num: 1,
            args: [1, 0x1000, 32, 0, 0, 0],
        };
        let darwin = marshal_syscall_frame(f, SyscallAbi::DarwinArm64).unwrap();
        assert_eq!(darwin.num, 4);
        assert_eq!(darwin.args, f.args);
        let back = marshal_syscall_frame(darwin, SyscallAbi::LinuxX86_64).unwrap();
        assert_eq!(back, f);

        let wx = SyscallFrame {
            abi: SyscallAbi::LinuxArm64,
            num: 226,
            args: [0x1000, 4096, PROT_WRITE | PROT_EXEC, 0, 0, 0],
        };
        assert_eq!(
            marshal_syscall_frame(wx, SyscallAbi::DarwinX86_64),
            Err(SyscallError::WxViolation)
        );
        assert_eq!(
            unmarshal_syscall_number(SyscallAbi::LinuxX86_64, 9999),
            Err(SyscallError::UnsupportedSyscall)
        );

        assert_eq!(
            translate_errno_return(SyscallAbi::LinuxX86_64, SyscallAbi::DarwinArm64, -22, false),
            (22, true)
        );
        assert_eq!(
            translate_errno_return(SyscallAbi::DarwinArm64, SyscallAbi::LinuxX86_64, 22, true),
            (-22, false)
        );
        assert_eq!(
            translate_errno_return(SyscallAbi::LinuxX86_64, SyscallAbi::DarwinArm64, 42, false),
            (42, false)
        );
    }
}
