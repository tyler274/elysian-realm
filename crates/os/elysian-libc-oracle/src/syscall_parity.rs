//! Linux v7.4 syscall parity, errno bounds, and ABI struct-layout checker.

use crate::LibcOracleError;
use crate::matrix::TargetArch;

/// Minimum canonical negative Linux errno return value (`-MAX_ERRNO`).
pub const LINUX_ERRNO_MIN: i64 = -4095;
/// Maximum canonical negative Linux errno return value (`-1`).
pub const LINUX_ERRNO_MAX: i64 = -1;
/// Number of core Linux v7.4 syscalls verified by the default matrix.
pub const CORE_SYSCALL_COUNT: usize = 16;

/// Canonical Linux v7.4 syscall entry with dual-architecture numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyscallSpec {
    /// Human-readable canonical syscall name.
    pub name: &'static str,
    /// `x86_64` syscall number.
    pub nr_x86_64: u32,
    /// `aarch64` syscall number.
    pub nr_aarch64: u32,
    /// Bit index (`0..64`) inside the compact parity mask.
    pub bit_index: u8,
    /// Whether this syscall is mandatory for static zero-C runtimes.
    pub required_zero_c: bool,
}

impl SyscallSpec {
    /// Returns the syscall number for `arch`.
    #[must_use]
    pub const fn number_for(self, arch: TargetArch) -> u32 {
        match arch {
            TargetArch::X86_64 => self.nr_x86_64,
            TargetArch::Aarch64 => self.nr_aarch64,
        }
    }
}

/// Core Linux v7.4 syscall table shared by static zero-C and dynamic profiles.
pub const CORE_LINUX_V74_SYSCALLS: [SyscallSpec; CORE_SYSCALL_COUNT] = [
    SyscallSpec {
        name: "read",
        nr_x86_64: 0,
        nr_aarch64: 63,
        bit_index: 0,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "write",
        nr_x86_64: 1,
        nr_aarch64: 64,
        bit_index: 1,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "close",
        nr_x86_64: 3,
        nr_aarch64: 57,
        bit_index: 2,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "mmap",
        nr_x86_64: 9,
        nr_aarch64: 222,
        bit_index: 3,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "mprotect",
        nr_x86_64: 10,
        nr_aarch64: 226,
        bit_index: 4,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "munmap",
        nr_x86_64: 11,
        nr_aarch64: 215,
        bit_index: 5,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "rt_sigaction",
        nr_x86_64: 13,
        nr_aarch64: 134,
        bit_index: 6,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "rt_sigprocmask",
        nr_x86_64: 14,
        nr_aarch64: 135,
        bit_index: 7,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "futex",
        nr_x86_64: 202,
        nr_aarch64: 98,
        bit_index: 8,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "exit_group",
        nr_x86_64: 231,
        nr_aarch64: 94,
        bit_index: 9,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "openat",
        nr_x86_64: 257,
        nr_aarch64: 56,
        bit_index: 10,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "getrandom",
        nr_x86_64: 318,
        nr_aarch64: 278,
        bit_index: 11,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "statx",
        nr_x86_64: 332,
        nr_aarch64: 291,
        bit_index: 12,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "io_uring_setup",
        nr_x86_64: 425,
        nr_aarch64: 425,
        bit_index: 13,
        required_zero_c: false,
    },
    SyscallSpec {
        name: "clone3",
        nr_x86_64: 435,
        nr_aarch64: 435,
        bit_index: 14,
        required_zero_c: true,
    },
    SyscallSpec {
        name: "futex_waitv",
        nr_x86_64: 449,
        nr_aarch64: 449,
        bit_index: 15,
        required_zero_c: false,
    },
];

/// Returns `true` iff `ret` lies in the canonical Linux negative errno range `-4095..=-1`.
#[must_use]
pub const fn is_linux_errno_ret(ret: i64) -> bool {
    ret >= LINUX_ERRNO_MIN && ret <= LINUX_ERRNO_MAX
}

/// Decodes a Linux raw syscall return value into `Ok(ret)` or `Err(positive_errno)`.
pub const fn decode_linux_syscall_ret(ret: i64) -> Result<u64, u16> {
    if is_linux_errno_ret(ret) {
        Err((-ret) as u16)
    } else if ret >= 0 {
        Ok(ret as u64)
    } else {
        // Out-of-range negative return must never silently turn into a huge positive value.
        Err(38) // ENOSYS fallback fail-closed
    }
}

/// Expected ABI size and alignment for a Linux kernel/libc struct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StructLayoutSpec {
    /// Struct name.
    pub name: &'static str,
    /// Expected size in bytes.
    pub size_bytes: u32,
    /// Expected alignment in bytes (must be a non-zero power of two).
    pub align_bytes: u32,
}

/// Canonical Linux v7.4 ABI struct layouts shared across profiles.
pub const CORE_STRUCT_LAYOUTS: [StructLayoutSpec; 6] = [
    StructLayoutSpec {
        name: "statx",
        size_bytes: 256,
        align_bytes: 8,
    },
    StructLayoutSpec {
        name: "timespec",
        size_bytes: 16,
        align_bytes: 8,
    },
    StructLayoutSpec {
        name: "iovec",
        size_bytes: 16,
        align_bytes: 8,
    },
    StructLayoutSpec {
        name: "futex_waitv",
        size_bytes: 24,
        align_bytes: 8,
    },
    StructLayoutSpec {
        name: "sigset_t",
        size_bytes: 8,
        align_bytes: 8,
    },
    StructLayoutSpec {
        name: "open_how",
        size_bytes: 24,
        align_bytes: 8,
    },
];

/// Checks exact size/alignment parity and rejects zero or non-power-of-two alignments.
pub const fn check_struct_layout_parity(
    expected: StructLayoutSpec,
    observed_size: u32,
    observed_align: u32,
) -> Result<(), LibcOracleError> {
    if expected.size_bytes == 0
        || expected.align_bytes == 0
        || !expected.align_bytes.is_power_of_two()
        || !observed_align.is_power_of_two()
    {
        return Err(LibcOracleError::StructLayoutMismatch);
    }
    if expected.size_bytes == observed_size && expected.align_bytes == observed_align {
        Ok(())
    } else {
        Err(LibcOracleError::StructLayoutMismatch)
    }
}

/// Checks that every required syscall bit is present in `supported_mask` and no
/// duplicate syscall numbers exist for `arch`.
pub fn check_syscall_parity(
    table: &[SyscallSpec],
    arch: TargetArch,
    supported_mask: u64,
    require_zero_c_only: bool,
) -> Result<usize, LibcOracleError> {
    let mut covered = 0usize;
    let mut i = 0;
    while i < table.len() {
        let entry = table[i];
        if entry.bit_index >= 64 {
            return Err(LibcOracleError::SyscallParityMismatch);
        }
        let mut j = i + 1;
        while j < table.len() {
            if table[j].number_for(arch) == entry.number_for(arch)
                || table[j].bit_index == entry.bit_index
            {
                return Err(LibcOracleError::SyscallParityMismatch);
            }
            j += 1;
        }
        let bit = 1u64 << entry.bit_index;
        let present = (supported_mask & bit) != 0;
        let needed = !require_zero_c_only || entry.required_zero_c;
        if needed && !present {
            return Err(LibcOracleError::SyscallParityMismatch);
        }
        if present {
            covered += 1;
        }
        i += 1;
    }
    Ok(covered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syscall_table_unique_and_parity_enforced() {
        let full_mask = (1u64 << CORE_SYSCALL_COUNT) - 1;
        assert_eq!(
            check_syscall_parity(
                &CORE_LINUX_V74_SYSCALLS,
                TargetArch::X86_64,
                full_mask,
                false
            )
            .unwrap(),
            CORE_SYSCALL_COUNT
        );
        assert_eq!(
            check_syscall_parity(
                &CORE_LINUX_V74_SYSCALLS,
                TargetArch::Aarch64,
                full_mask,
                false
            )
            .unwrap(),
            CORE_SYSCALL_COUNT
        );
        // Drop io_uring_setup (bit 13, optional for zero-C)
        let without_optional = full_mask & !(1u64 << 13);
        assert!(
            check_syscall_parity(
                &CORE_LINUX_V74_SYSCALLS,
                TargetArch::X86_64,
                without_optional,
                true
            )
            .is_ok()
        );
        // Drop futex (bit 8, required)
        let missing_required = full_mask & !(1u64 << 8);
        assert_eq!(
            check_syscall_parity(
                &CORE_LINUX_V74_SYSCALLS,
                TargetArch::X86_64,
                missing_required,
                true
            ),
            Err(LibcOracleError::SyscallParityMismatch)
        );
    }

    #[test]
    fn errno_and_struct_layout_checks() {
        assert_eq!(decode_linux_syscall_ret(0), Ok(0));
        assert_eq!(decode_linux_syscall_ret(42), Ok(42));
        assert_eq!(decode_linux_syscall_ret(-1), Err(1));
        assert_eq!(decode_linux_syscall_ret(-22), Err(22));
        assert_eq!(decode_linux_syscall_ret(-4095), Err(4095));
        assert_eq!(decode_linux_syscall_ret(-4096), Err(38));

        for layout in CORE_STRUCT_LAYOUTS {
            assert!(
                check_struct_layout_parity(layout, layout.size_bytes, layout.align_bytes).is_ok()
            );
            assert!(
                check_struct_layout_parity(layout, layout.size_bytes + 8, layout.align_bytes)
                    .is_err()
            );
            assert!(check_struct_layout_parity(layout, layout.size_bytes, 3).is_err());
        }
    }
}
