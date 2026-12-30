//! Multi-libc conformance and ABI matrix across `glibc`, `elysian-relibc`,
//! `eyra`/`c-ward` static zero-C, and `musl`.

use crate::LibcOracleError;

/// Canonical count of libc profiles evaluated in the matrix.
pub const LIBC_PROFILE_COUNT: usize = 4;

/// Supported target libc profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LibcProfile {
    /// GNU C library dynamic baseline (`glibc`).
    Glibc = 0,
    /// ElyOS Rust-backed libc compatibility layer (`elysian-relibc`).
    ElysianRelibc = 1,
    /// Pure-Rust static zero-C runtime (`eyra` / `c-ward`).
    EyraStaticZeroC = 2,
    /// Lightweight C runtime (`musl`).
    Musl = 3,
}

impl LibcProfile {
    /// Returns the canonical ASCII identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Glibc => "glibc",
            Self::ElysianRelibc => "elysian-relibc",
            Self::EyraStaticZeroC => "eyra-static-zero-c",
            Self::Musl => "musl",
        }
    }

    /// Decodes a `u8` tag safely.
    #[must_use]
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Glibc),
            1 => Some(Self::ElysianRelibc),
            2 => Some(Self::EyraStaticZeroC),
            3 => Some(Self::Musl),
            _ => None,
        }
    }
}

/// Supported CPU target architecture for syscall/ABI parity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetArch {
    /// 64-bit x86 (`x86_64`).
    X86_64,
    /// 64-bit ARM (`aarch64`).
    Aarch64,
}

/// Workload tier evaluated against each libc profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadClass {
    /// Static core command-line utilities (`init`, `ls`, `cat`, etc.).
    CoreCli,
    /// Early boot initrd binaries.
    Initrd,
    /// Storage and ZFS management binaries.
    ZfsTooling,
    /// Dynamic desktop / GUI stack requiring shared-library loading.
    DynamicDesktop,
}

/// Declared capability and purity contract of a libc profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LibcProfileSpec {
    /// Profile identifier.
    pub profile: LibcProfile,
    /// Implemented purely in Rust with zero C translation units.
    pub pure_rust: bool,
    /// Statically linked with zero C runtime objects (`c_runtime_objects == 0`).
    pub static_zero_c: bool,
    /// Supports ELF binaries without `PT_INTERP`.
    pub supports_no_pt_interp: bool,
    /// Supports `ElyMalloc` allocator swap / integration.
    pub supports_elymalloc_swap: bool,
    /// Covers the Linux v7.4 core syscall subset.
    pub supports_linux_v74_syscalls: bool,
    /// Supports POSIX thread futex synchronization.
    pub supports_pthread_futex: bool,
    /// Number of C runtime object files linked into the profile.
    pub c_runtime_objects: u16,
}

/// Returns the canonical specification for `profile`.
#[must_use]
pub const fn canonical_libc_spec(profile: LibcProfile) -> LibcProfileSpec {
    match profile {
        LibcProfile::Glibc => LibcProfileSpec {
            profile,
            pure_rust: false,
            static_zero_c: false,
            supports_no_pt_interp: false,
            supports_elymalloc_swap: true,
            supports_linux_v74_syscalls: true,
            supports_pthread_futex: true,
            c_runtime_objects: 6,
        },
        LibcProfile::ElysianRelibc => LibcProfileSpec {
            profile,
            pure_rust: true,
            static_zero_c: false,
            supports_no_pt_interp: true,
            supports_elymalloc_swap: true,
            supports_linux_v74_syscalls: true,
            supports_pthread_futex: true,
            c_runtime_objects: 0,
        },
        LibcProfile::EyraStaticZeroC => LibcProfileSpec {
            profile,
            pure_rust: true,
            static_zero_c: true,
            supports_no_pt_interp: true,
            supports_elymalloc_swap: true,
            supports_linux_v74_syscalls: true,
            supports_pthread_futex: true,
            c_runtime_objects: 0,
        },
        LibcProfile::Musl => LibcProfileSpec {
            profile,
            pure_rust: false,
            static_zero_c: false,
            supports_no_pt_interp: true,
            supports_elymalloc_swap: false,
            supports_linux_v74_syscalls: true,
            supports_pthread_futex: true,
            c_runtime_objects: 4,
        },
    }
}

/// Returns all canonical libc profile specs in deterministic order.
#[must_use]
pub const fn canonical_libc_matrix() -> [LibcProfileSpec; LIBC_PROFILE_COUNT] {
    [
        canonical_libc_spec(LibcProfile::Glibc),
        canonical_libc_spec(LibcProfile::ElysianRelibc),
        canonical_libc_spec(LibcProfile::EyraStaticZeroC),
        canonical_libc_spec(LibcProfile::Musl),
    ]
}

/// Validates structural invariants of a libc profile specification.
pub const fn is_valid_libc_spec(spec: LibcProfileSpec) -> bool {
    if spec.pure_rust && spec.c_runtime_objects != 0 {
        return false;
    }
    if spec.static_zero_c
        && (!spec.pure_rust || !spec.supports_no_pt_interp || spec.c_runtime_objects != 0)
    {
        return false;
    }
    true
}

/// Fallible wrapper around [`is_valid_libc_spec`].
pub const fn validate_libc_spec(spec: LibcProfileSpec) -> Result<(), LibcOracleError> {
    if is_valid_libc_spec(spec) {
        Ok(())
    } else {
        Err(LibcOracleError::InvalidZeroCProfile)
    }
}

/// Reports whether `spec` satisfies the runtime contract for `workload`.
#[must_use]
pub const fn spec_supports_workload(spec: LibcProfileSpec, workload: WorkloadClass) -> bool {
    if !is_valid_libc_spec(spec) || !spec.supports_linux_v74_syscalls {
        return false;
    }
    match workload {
        WorkloadClass::CoreCli | WorkloadClass::Initrd | WorkloadClass::ZfsTooling => {
            spec.supports_no_pt_interp && spec.supports_pthread_futex
        }
        WorkloadClass::DynamicDesktop => !spec.static_zero_c && spec.supports_pthread_futex,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_matrix_valid_and_eyra_is_static_zero_c() {
        for spec in canonical_libc_matrix() {
            assert!(validate_libc_spec(spec).is_ok());
        }
        let eyra = canonical_libc_spec(LibcProfile::EyraStaticZeroC);
        assert!(eyra.pure_rust && eyra.static_zero_c && eyra.c_runtime_objects == 0);
        assert!(spec_supports_workload(eyra, WorkloadClass::CoreCli));
        assert!(spec_supports_workload(eyra, WorkloadClass::Initrd));
        assert!(spec_supports_workload(eyra, WorkloadClass::ZfsTooling));
        assert!(!spec_supports_workload(eyra, WorkloadClass::DynamicDesktop));
    }

    #[test]
    fn rejects_static_zero_c_with_c_objects() {
        let mut bad = canonical_libc_spec(LibcProfile::EyraStaticZeroC);
        bad.c_runtime_objects = 1;
        assert_eq!(
            validate_libc_spec(bad),
            Err(LibcOracleError::InvalidZeroCProfile)
        );
    }
}
