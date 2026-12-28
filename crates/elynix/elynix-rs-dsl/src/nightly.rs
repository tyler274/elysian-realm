//! Optional nightly-only DSL showcase (`--features nightly-dsl`).
//!
//! Uses `adt_const_params` and `const_trait_impl` (RFC 3762 `const impl` syntax).

use core::marker::ConstParamTy;

use crate::drv::is_pci_allowed;

/// Architecture enum usable directly as an ADT const generic parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ConstParamTy)]
pub enum ConstArch {
    /// `x86_64`.
    X86_64,
    /// `aarch64`.
    Aarch64,
}

/// OS enum usable directly as an ADT const generic parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ConstParamTy)]
pub enum ConstOs {
    /// Linux compatibility target.
    Linux,
    /// Native Elysia target.
    Elysia,
}

/// License enum usable directly as an ADT const generic parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ConstParamTy)]
pub enum ConstLicense {
    /// MIT License.
    Mit,
    /// Apache-2.0 License.
    Apache2,
    /// Dual `MIT OR Apache-2.0`.
    MitOrApache2,
}

/// Type-level derivation specification parameterized by ADT const generics.
pub struct ConstDrvSpec<const ARCH: ConstArch, const OS: ConstOs, const LIC: ConstLicense>;

impl<const ARCH: ConstArch, const OS: ConstOs, const LIC: ConstLicense>
    ConstDrvSpec<ARCH, OS, LIC>
{
    /// Resolves the canonical platform string at compile time.
    #[must_use]
    pub const fn platform() -> &'static str {
        match (ARCH, OS) {
            (ConstArch::X86_64, ConstOs::Linux) => "x86_64-linux",
            (ConstArch::Aarch64, ConstOs::Linux) => "aarch64-linux",
            (ConstArch::X86_64, ConstOs::Elysia) => "x86_64-elysia",
            (ConstArch::Aarch64, ConstOs::Elysia) => "aarch64-elysia",
        }
    }
}

/// Const trait policy contract (RFC 3762).
pub const trait ConstPolicyCheck {
    /// Returns `true` when the value passes compile-time policy checks.
    fn is_policy_allowed(&self) -> bool;
}

/// Wrapper around a PCI `(vendor, device)` ID pair checked at const time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciPair(pub u16, pub u16);

const impl ConstPolicyCheck for PciPair {
    fn is_policy_allowed(&self) -> bool {
        is_pci_allowed(self.0, self.1)
    }
}
