//! Core typed IR definitions for `elynix-typed-ir`.

use std::collections::BTreeMap;
use std::fmt;

use elynix_drv::{DrvError, DrvOutput};

/// Maximum permitted path length in UTF-8 bytes.
pub const MAX_PATH_BYTES: usize = 1_024;
/// Maximum derivations permitted in a single [`TypedModule`].
pub const MAX_MODULE_DRVS: usize = 256;
/// Maximum input references permitted on a single [`TypedDrv`].
pub const MAX_INPUT_REFS: usize = 256;
/// Maximum environment variables permitted on a single [`TypedDrv`].
pub const MAX_ENV_VARS: usize = 256;
/// Maximum outputs permitted on a single [`TypedDrv`].
pub const MAX_OUTPUTS: usize = 16;

/// Unconditionally denied NVMe controller ID (`144d:a80a`, `M28.6`).
pub const DENIED_PCI_SAMSUNG_A80A: (u16, u16) = (0x144d, 0xa80a);
/// Unconditionally denied NVMe controller ID (`144d:a80c`, `M28.6`).
pub const DENIED_PCI_SAMSUNG_A80C: (u16, u16) = (0x144d, 0xa80c);

/// Supported target platform triples for typed derivations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetTriple {
    /// `x86_64-linux` compatibility target.
    X86_64Linux,
    /// `aarch64-linux` compatibility target.
    Aarch64Linux,
    /// `x86_64-elysia` native target.
    X86_64Elysia,
    /// `aarch64-elysia` native target.
    Aarch64Elysia,
}

impl TargetTriple {
    /// Returns the canonical platform string written into `Derivation::platform`.
    #[must_use]
    pub const fn as_platform_str(self) -> &'static str {
        match self {
            Self::X86_64Linux => "x86_64-linux",
            Self::Aarch64Linux => "aarch64-linux",
            Self::X86_64Elysia => "x86_64-elysia",
            Self::Aarch64Elysia => "aarch64-elysia",
        }
    }

    /// Returns `true` for Elysia-native targets.
    #[must_use]
    pub const fn is_elysia_native(self) -> bool {
        matches!(self, Self::X86_64Elysia | Self::Aarch64Elysia)
    }
}

/// License classification tag carried by each [`TypedDrv`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LicenseTag {
    /// MIT License.
    Mit,
    /// Apache License 2.0.
    Apache2,
    /// Dual `MIT OR Apache-2.0`.
    MitOrApache2,
    /// BSD 2-Clause License.
    Bsd2,
    /// BSD 3-Clause License.
    Bsd3,
    /// ISC License.
    Isc,
    /// Proprietary or restricted license rejected when permissive-only policy is active.
    Restricted,
}

impl LicenseTag {
    /// Returns `true` when the license is permissive clean-room compatible.
    #[must_use]
    pub const fn is_permissive(self) -> bool {
        !matches!(self, Self::Restricted)
    }
}

/// Input reference attached to a [`TypedDrv`], tagged for zero-IFD enforcement.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InputRef {
    /// Pure content-addressed or store source path with lowercase SHA-256 hex digest.
    PureStorePath {
        /// Absolute store path.
        path: String,
        /// 64-character lowercase hexadecimal SHA-256 digest.
        sha256_hex: String,
    },
    /// Pure reference to a declared output of another derivation.
    PureDrvOutput {
        /// Absolute `.drv` path (or module-local derivation key ending in `.drv`).
        drv_path: String,
        /// Requested output name (e.g. `"out"`).
        output: String,
    },
    /// Forbidden Import-From-Derivation input rejected in zero-IFD mode.
    IfdForbidden {
        /// Diagnostic expression label.
        expr: String,
    },
}

impl InputRef {
    /// Returns `true` when this input reference avoids Import-From-Derivation.
    #[must_use]
    pub const fn is_zero_ifd(&self) -> bool {
        !matches!(self, Self::IfdForbidden { .. })
    }
}

/// Policy constraints enforced fail-closed during IR lowering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyConstraint {
    /// Additional denied `(vendor_id, device_id)` PCI pairs beyond `M28.6` defaults.
    pub extra_denied_pci: Vec<(u16, u16)>,
    /// Maximum allowed path byte length (`<= MAX_PATH_BYTES`).
    pub max_path_bytes: usize,
    /// Capability bits that every derivation must hold.
    pub required_caps: u64,
    /// Maximum capability mask permitted for derivations.
    pub allowed_caps: u64,
    /// Whether IFD inputs are allowed (`false` enforces strict zero-IFD).
    pub allow_ifd: bool,
    /// Whether only permissive licenses are accepted.
    pub require_permissive_license: bool,
    /// Additional denied top-level path segments (matched ASCII case-insensitively).
    pub extra_denied_segments: Vec<String>,
}

impl Default for PolicyConstraint {
    fn default() -> Self {
        Self {
            extra_denied_pci: Vec::new(),
            max_path_bytes: MAX_PATH_BYTES,
            required_caps: 0,
            allowed_caps: u64::MAX,
            allow_ifd: false,
            require_permissive_license: true,
            extra_denied_segments: Vec::new(),
        }
    }
}

/// Single typed derivation declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedDrv {
    /// Canonical derivation key (e.g. `"/nix/store/aaaa-app.drv"`).
    pub name: String,
    /// Target platform triple.
    pub target: TargetTriple,
    /// License classification tag.
    pub license: LicenseTag,
    /// Absolute builder executable path.
    pub builder: String,
    /// Builder argument list.
    pub args: Vec<String>,
    /// Declared outputs (sorted canonically during lowering).
    pub outputs: Vec<DrvOutput>,
    /// Input references (sorted and tagged zero-IFD during lowering).
    pub inputs: Vec<InputRef>,
    /// Environment map (emitted canonically sorted by key).
    pub env: BTreeMap<String, String>,
    /// Requested capability mask.
    pub requested_caps: u64,
    /// PCI devices referenced by this derivation (checked against denylist).
    pub pci_devices: Vec<(u16, u16)>,
}

/// Typed module bundling derivations under a single [`PolicyConstraint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedModule {
    /// Module identifier.
    pub name: String,
    /// Module-wide lowering policy.
    pub policy: PolicyConstraint,
    /// Derivations contained in the module.
    pub derivations: Vec<TypedDrv>,
}

/// Errors produced by fail-closed lowering from typed IR to `elynix-drv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoweringError {
    /// Module contained zero derivations.
    EmptyModule,
    /// A required string field was empty.
    EmptyField(&'static str),
    /// Input count, output count, env count, or module size exceeded bounds.
    TooManyEntries(&'static str),
    /// Import-From-Derivation input rejected by zero-IFD policy.
    IfdViolation(String),
    /// Referenced PCI device matched the unconditional or policy denylist.
    DeniedPciDevice(u16, u16),
    /// Path violated syntax, length, encoding, or traversal rules.
    InvalidPath(String),
    /// Path hit a protected host prefix or policy denylist segment.
    DeniedPath(String),
    /// Derivation requested disallowed capabilities or lacked required ones.
    CapabilityViolation,
    /// Derivation license violated permissive-only policy.
    LicenseViolation(String),
    /// Input SHA-256 hash was not 64 lowercase ASCII hex digits.
    InvalidHashDigest(String),
    /// Duplicate derivation name inside module.
    DuplicateDerivation(String),
    /// Duplicate output name inside derivation.
    DuplicateOutput(String),
    /// Cycle detected in the lowered module dependency graph.
    CycleDetected(String),
    /// Underlying `elynix-drv` validation error.
    Drv(DrvError),
}

impl fmt::Display for LoweringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyModule => write!(f, "typed module contains no derivations"),
            Self::EmptyField(field) => write!(f, "required field is empty: {field}"),
            Self::TooManyEntries(field) => write!(f, "entry count exceeds limit for {field}"),
            Self::IfdViolation(expr) => write!(f, "zero-IFD policy rejected input: {expr}"),
            Self::DeniedPciDevice(v, d) => write!(f, "denied PCI device: {v:04x}:{d:04x}"),
            Self::InvalidPath(p) => write!(f, "invalid path: {p}"),
            Self::DeniedPath(p) => write!(f, "denied path: {p}"),
            Self::CapabilityViolation => write!(f, "capability policy violation"),
            Self::LicenseViolation(n) => write!(f, "restricted license rejected for {n}"),
            Self::InvalidHashDigest(h) => write!(f, "invalid sha256 hex digest: {h}"),
            Self::DuplicateDerivation(n) => write!(f, "duplicate derivation: {n}"),
            Self::DuplicateOutput(o) => write!(f, "duplicate output: {o}"),
            Self::CycleDetected(n) => write!(f, "dependency cycle detected at {n}"),
            Self::Drv(e) => write!(f, "elynix-drv error: {e}"),
        }
    }
}

impl std::error::Error for LoweringError {}
