//! Zero-cost architecture, OS, license, and IFD typestate markers.

use std::fmt;

use elynix_typed_ir::{LicenseTag, LoweringError, TargetTriple};

/// Target architecture marker: `x86_64`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct X86_64;
/// Target architecture marker: `aarch64`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Aarch64;

/// Target OS marker: Linux compatibility ABI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Linux;
/// Target OS marker: native Elysia ABI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Elysia;

/// License marker: MIT.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mit;
/// License marker: Apache-2.0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Apache2;
/// License marker: `MIT OR Apache-2.0`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MitOrApache2;
/// License marker: BSD-2-Clause.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bsd2;
/// License marker: BSD-3-Clause.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bsd3;
/// License marker: ISC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Isc;
/// License marker: restricted / non-permissive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Restricted;

/// Typestate marker proving no Import-From-Derivation inputs were added.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZeroIfd;
/// Typestate marker indicating at least one IFD input was added.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HasIfd;

/// Trait implemented by architecture marker types.
pub trait ArchMarker {
    /// Canonical architecture identifier (`0` = `x86_64`, `1` = `aarch64`).
    const ARCH_ID: u8;
}

impl ArchMarker for X86_64 {
    const ARCH_ID: u8 = 0;
}

impl ArchMarker for Aarch64 {
    const ARCH_ID: u8 = 1;
}

/// Trait implemented by OS marker types.
pub trait OsMarker {
    /// Canonical OS identifier (`0` = `linux`, `1` = `elysia`).
    const OS_ID: u8;
}

impl OsMarker for Linux {
    const OS_ID: u8 = 0;
}

impl OsMarker for Elysia {
    const OS_ID: u8 = 1;
}

/// Trait implemented by license marker types.
pub trait LicenseMarker {
    /// Corresponding runtime [`LicenseTag`].
    const TAG: LicenseTag;
    /// Whether the license is permissive clean-room compatible.
    const IS_PERMISSIVE: bool;
}

impl LicenseMarker for Mit {
    const TAG: LicenseTag = LicenseTag::Mit;
    const IS_PERMISSIVE: bool = true;
}

impl LicenseMarker for Apache2 {
    const TAG: LicenseTag = LicenseTag::Apache2;
    const IS_PERMISSIVE: bool = true;
}

impl LicenseMarker for MitOrApache2 {
    const TAG: LicenseTag = LicenseTag::MitOrApache2;
    const IS_PERMISSIVE: bool = true;
}

impl LicenseMarker for Bsd2 {
    const TAG: LicenseTag = LicenseTag::Bsd2;
    const IS_PERMISSIVE: bool = true;
}

impl LicenseMarker for Bsd3 {
    const TAG: LicenseTag = LicenseTag::Bsd3;
    const IS_PERMISSIVE: bool = true;
}

impl LicenseMarker for Isc {
    const TAG: LicenseTag = LicenseTag::Isc;
    const IS_PERMISSIVE: bool = true;
}

impl LicenseMarker for Restricted {
    const TAG: LicenseTag = LicenseTag::Restricted;
    const IS_PERMISSIVE: bool = false;
}

/// Trait implemented by IFD typestate markers ([`ZeroIfd`] and [`HasIfd`]).
pub trait IfdState {
    /// `true` only for [`ZeroIfd`].
    const IS_ZERO_IFD: bool;
}

impl IfdState for ZeroIfd {
    const IS_ZERO_IFD: bool = true;
}

impl IfdState for HasIfd {
    const IS_ZERO_IFD: bool = false;
}

/// Resolves an `(ArchMarker, OsMarker)` pair to its [`TargetTriple`].
#[must_use]
pub const fn resolve_target<A: ArchMarker, O: OsMarker>() -> TargetTriple {
    match (A::ARCH_ID, O::OS_ID) {
        (0, 0) => TargetTriple::X86_64Linux,
        (1, 0) => TargetTriple::Aarch64Linux,
        (0, 1) => TargetTriple::X86_64Elysia,
        _ => TargetTriple::Aarch64Elysia,
    }
}

/// Errors produced by `elynix-rs-dsl` validation and lowering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DslError {
    /// Bare root path `"/"` is disallowed for derivation names, builders, or inputs.
    BareRootPath,
    /// Builder argument count exceeded [`crate::drv::MAX_DRV_ARGS`].
    TooManyArgs(usize),
    /// Path matched a protected storage prefix or violated syntax bounds.
    StorageDenied(String),
    /// Underlying `elynix-typed-ir` lowering error.
    Lowering(LoweringError),
}

impl fmt::Display for DslError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BareRootPath => write!(f, "bare root path '/' is disallowed"),
            Self::TooManyArgs(n) => write!(f, "argument count {n} exceeds MAX_DRV_ARGS"),
            Self::StorageDenied(p) => write!(f, "storage path denied: {p}"),
            Self::Lowering(e) => write!(f, "lowering error: {e}"),
        }
    }
}

impl std::error::Error for DslError {}

impl From<LoweringError> for DslError {
    fn from(value: LoweringError) -> Self {
        Self::Lowering(value)
    }
}
