//! Opt-in AMD SVM / Intel VMX CPUID and MSR unmasking policy (`M46.4`,
//! `DAB-1946`).
//!
//! Nested virtualization is strictly disabled by default: callers receive
//! clearing masks for both `SVM` (`Fn8000_0001_ECX[2]`) and `VMX`
//! (`CPUID.1:ECX[5]`) and an empty MSR allowlist until `enable_nested_virt` is
//! explicitly set to `true` for a supported vendor.

use alloc::vec;
use alloc::vec::Vec;

use crate::config::FcExtError;

/// AMD extended feature CPUID leaf (`Fn8000_0001`).
pub const AMD_EXT_LEAF_FEATURES: u32 = 0x8000_0001;
/// AMD SVM feature revision and capabilities CPUID leaf (`Fn8000_000A`).
pub const AMD_EXT_LEAF_SVM: u32 = 0x8000_000A;
/// AMD `SVM` feature bit in `Fn8000_0001_ECX`.
pub const AMD_SVM_ECX_BIT: u32 = 1 << 2;
/// Allowlisted safe AMD `Fn8000_000A_EDX` SVM capability bits:
/// NPT (0), LBR virt (1), SVM lock (2), NRIP save (3), TSC rate MSR (4),
/// VMCB clean bits (5), Flush-by-ASID (6), Decode assists (7).
pub const AMD_SVM_EDX_SAFE_MASK: u32 = 0x0000_00FF;

/// Intel standard feature CPUID leaf (`CPUID.1`).
pub const INTEL_LEAF_FEATURES: u32 = 0x0000_0001;
/// Intel `VMX` feature bit in `CPUID.1:ECX`.
pub const INTEL_VMX_ECX_BIT: u32 = 1 << 5;

/// AMD `VM_CR` MSR.
pub const MSR_AMD_VM_CR: u32 = 0xC001_0114;
/// AMD `VM_HSAVE_PA` MSR.
pub const MSR_AMD_VM_HSAVE_PA: u32 = 0xC001_0117;
/// Intel `IA32_FEATURE_CONTROL` MSR.
pub const MSR_INTEL_FEATURE_CONTROL: u32 = 0x0000_003A;
/// Intel `IA32_VMX_BASIC` MSR.
pub const MSR_INTEL_VMX_BASIC: u32 = 0x0000_0480;

const AMD_ALLOWED_MSRS: [u32; 2] = [MSR_AMD_VM_CR, MSR_AMD_VM_HSAVE_PA];
const INTEL_ALLOWED_MSRS: [u32; 2] = [MSR_INTEL_FEATURE_CONTROL, MSR_INTEL_VMX_BASIC];

/// Target CPU vendor for opt-in nested virtualization masks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuVendor {
    /// AMD x86_64 (`SVM`).
    Amd,
    /// Intel x86_64 (`VMX`).
    Intel,
    /// Unknown or unsupported vendor (always rejected when opt-in is enabled).
    Unknown,
}

/// Nested virtualization CPUID/MSR unmasking policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NestedVirtPolicy {
    /// Opt-in flag (strictly `false` by default).
    pub enable_nested_virt: bool,
    /// Host/guest CPU vendor.
    pub vendor: CpuVendor,
    /// Expose AMD Nested Page Tables (`Fn8000_000A_EDX[0]`).
    pub allow_amd_npt: bool,
    /// Expose AMD Next-RIP save (`Fn8000_000A_EDX[3]`).
    pub allow_amd_nrip: bool,
    /// Expose AMD Flush-by-ASID (`Fn8000_000A_EDX[6]`).
    pub allow_amd_flush_by_asid: bool,
}

impl Default for NestedVirtPolicy {
    fn default() -> Self {
        Self {
            enable_nested_virt: false,
            vendor: CpuVendor::Unknown,
            allow_amd_npt: true,
            allow_amd_nrip: true,
            allow_amd_flush_by_asid: true,
        }
    }
}

/// Single deterministic CPUID leaf masking rule (`(reg & and_mask) | or_mask`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuidMask {
    /// CPUID leaf (`EAX` input).
    pub leaf: u32,
    /// Bitmask ANDed into `ECX`.
    pub ecx_and: u32,
    /// Bitmask ORed into `ECX` (never sets bits outside safe policy).
    pub ecx_or: u32,
    /// Bitmask ANDed into `EDX`.
    pub edx_and: u32,
    /// Bitmask ORed into `EDX`.
    pub edx_or: u32,
}

/// Computes the validated `ECX`/`EDX` CPUID masks for `policy`.
///
/// When `enable_nested_virt == false`, returns clearing masks that explicitly
/// mask off both AMD `SVM` and Intel `VMX`.
pub fn compute_cpuid_masks(policy: &NestedVirtPolicy) -> Result<Vec<CpuidMask>, FcExtError> {
    if !policy.enable_nested_virt {
        return Ok(vec![
            CpuidMask {
                leaf: AMD_EXT_LEAF_FEATURES,
                ecx_and: !AMD_SVM_ECX_BIT,
                ecx_or: 0,
                edx_and: u32::MAX,
                edx_or: 0,
            },
            CpuidMask {
                leaf: INTEL_LEAF_FEATURES,
                ecx_and: !INTEL_VMX_ECX_BIT,
                ecx_or: 0,
                edx_and: u32::MAX,
                edx_or: 0,
            },
        ]);
    }

    match policy.vendor {
        CpuVendor::Amd => {
            let mut edx_mask = 0u32;
            if policy.allow_amd_npt {
                edx_mask |= 1 << 0;
            }
            if policy.allow_amd_nrip {
                edx_mask |= 1 << 3;
            }
            if policy.allow_amd_flush_by_asid {
                edx_mask |= 1 << 6;
            }
            let safe_edx = edx_mask & AMD_SVM_EDX_SAFE_MASK;
            Ok(vec![
                CpuidMask {
                    leaf: AMD_EXT_LEAF_FEATURES,
                    ecx_and: u32::MAX,
                    ecx_or: AMD_SVM_ECX_BIT,
                    edx_and: u32::MAX,
                    edx_or: 0,
                },
                CpuidMask {
                    leaf: AMD_EXT_LEAF_SVM,
                    ecx_and: u32::MAX,
                    ecx_or: 0,
                    edx_and: AMD_SVM_EDX_SAFE_MASK,
                    edx_or: safe_edx,
                },
            ])
        }
        CpuVendor::Intel => Ok(vec![CpuidMask {
            leaf: INTEL_LEAF_FEATURES,
            ecx_and: u32::MAX,
            ecx_or: INTEL_VMX_ECX_BIT,
            edx_and: u32::MAX,
            edx_or: 0,
        }]),
        CpuVendor::Unknown => Err(FcExtError::UnsupportedCpuVendor),
    }
}

/// Returns the allowlisted nested-virt MSR indices for `policy`.
#[must_use]
pub const fn allowed_nested_msrs(policy: &NestedVirtPolicy) -> &'static [u32] {
    if !policy.enable_nested_virt {
        return &[];
    }
    match policy.vendor {
        CpuVendor::Amd => &AMD_ALLOWED_MSRS,
        CpuVendor::Intel => &INTEL_ALLOWED_MSRS,
        CpuVendor::Unknown => &[],
    }
}
