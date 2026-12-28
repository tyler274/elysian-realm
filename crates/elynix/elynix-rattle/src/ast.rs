//! AST definitions and hard bounds for `.rt` refinement configuration modules.

use std::collections::BTreeMap;

use elynix_typed_ir::{InputRef, LicenseTag, PolicyConstraint, TargetTriple};

/// Maximum source size in UTF-8 bytes accepted by [`crate::parse_rt_module`].
pub const MAX_SOURCE_BYTES: usize = 131_072;
/// Maximum source line count accepted by [`crate::parse_rt_module`].
pub const MAX_SOURCE_LINES: usize = 2_048;
/// Maximum `config` blocks permitted in one `.rt` module.
pub const MAX_CONFIGS: usize = 64;
/// Maximum declared fields (runtime + ghost) per `config`.
pub const MAX_FIELDS: usize = 64;
/// Maximum `requires` / `ensures` clauses per `config`.
pub const MAX_CLAUSES: usize = 32;
/// Maximum input references per `config`.
pub const MAX_INPUT_SET: usize = 64;
/// Maximum port claims per `config`.
pub const MAX_PORTS: usize = 64;
/// Maximum mount claims per `config`.
pub const MAX_MOUNTS: usize = 64;
/// Maximum ZFS dataset claims per `config`.
pub const MAX_ZFS_DATASETS: usize = 64;

/// Refinement field type recognized by `.rt` configs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RtType {
    /// 16-bit unsigned integer (e.g. port).
    U16,
    /// 64-bit unsigned integer.
    U64,
    /// Boolean predicate value.
    Bool,
    /// String value.
    Str,
    /// Absolute store path.
    StorePath,
    /// Capability bitmask.
    CapMask,
    /// Linear secret handle type.
    SecretToken,
    /// Proof-only erased ghost value.
    Ghost,
}

/// Field declaration inside an [`RtConfig`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtField {
    /// Field identifier.
    pub name: String,
    /// Declared refinement type.
    pub ty: RtType,
    /// `true` when declared with `ghost` (erased before lowering).
    pub is_ghost: bool,
    /// Optional literal initializer.
    pub value: Option<String>,
}

/// Logical precondition (`requires`) or postcondition (`ensures`) clause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtClause {
    /// Raw clause expression text.
    pub expr: String,
    /// `true` for `requires`, `false` for `ensures`.
    pub is_requires: bool,
}

/// Classification of a linear resource token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinearKind {
    /// Linear capability grant token.
    Capability,
    /// Linear secret handle token (must never leak or duplicate).
    Secret,
}

/// Linear token declaration or consumption event inside an [`RtConfig`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinearToken {
    /// Token identifier.
    pub name: String,
    /// Token kind.
    pub kind: LinearKind,
    /// Number of times this token was consumed (`must == 1`).
    pub consume_count: usize,
}

/// Transport protocol for a [`PortClaim`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortProto {
    /// TCP port claim.
    Tcp,
    /// UDP port claim.
    Udp,
}

/// Exclusive port binding claim checked for module-wide disjointness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortClaim {
    /// Transport protocol.
    pub proto: PortProto,
    /// Non-zero port number (`1..=65535`).
    pub port: u16,
}

/// Mount point ownership claim checked for disjointness and denied prefixes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MountClaim {
    /// Canonical absolute mount path.
    pub path: String,
}

/// ZFS dataset ownership claim checked for validity and disjointness.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ZfsClaim {
    /// ZFS dataset path (e.g. `"tank/svc/db"`).
    pub dataset: String,
}

/// Single parsed `.rt` refinement configuration unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtConfig {
    /// Canonical derivation name (e.g. `"/nix/store/aaaa-svc.drv"`).
    pub name: String,
    /// Target triple for lowering.
    pub target: TargetTriple,
    /// License classification tag.
    pub license: LicenseTag,
    /// Absolute builder executable path.
    pub builder: String,
    /// Builder arguments.
    pub args: Vec<String>,
    /// Declared `(output_name, output_path)` pairs.
    pub outputs: Vec<(String, String)>,
    /// Raw input references (normalized via HIT order-independence during checking).
    pub inputs: Vec<InputRef>,
    /// Runtime environment entries (must never collide with `ghost` field names).
    pub env: BTreeMap<String, String>,
    /// Requested capability mask.
    pub requested_caps: u64,
    /// Referenced `(vendor, device)` PCI pairs.
    pub pci_devices: Vec<(u16, u16)>,
    /// Declared runtime and ghost fields.
    pub fields: Vec<RtField>,
    /// Logical `requires` / `ensures` clauses.
    pub clauses: Vec<RtClause>,
    /// Declared linear capability/secret tokens.
    pub linear_tokens: Vec<LinearToken>,
    /// Linear token consumption events recorded in source order.
    pub consumptions: Vec<String>,
    /// Whether `#[total]` was declared.
    pub total: bool,
    /// Whether `#[never_panics]` was declared.
    pub never_panics: bool,
    /// Declared exclusive port claims.
    pub ports: Vec<PortClaim>,
    /// Declared mount point claims.
    pub mounts: Vec<MountClaim>,
    /// Declared ZFS dataset claims.
    pub zfs_datasets: Vec<ZfsClaim>,
}

impl RtConfig {
    /// Creates an empty [`RtConfig`] with safe defaults.
    #[must_use]
    pub fn new(name: String) -> Self {
        Self {
            name,
            target: TargetTriple::X86_64Elysia,
            license: LicenseTag::MitOrApache2,
            builder: String::new(),
            args: Vec::new(),
            outputs: Vec::new(),
            inputs: Vec::new(),
            env: BTreeMap::new(),
            requested_caps: 0,
            pci_devices: Vec::new(),
            fields: Vec::new(),
            clauses: Vec::new(),
            linear_tokens: Vec::new(),
            consumptions: Vec::new(),
            total: false,
            never_panics: false,
            ports: Vec::new(),
            mounts: Vec::new(),
            zfs_datasets: Vec::new(),
        }
    }
}

/// Complete parsed `.rt` module bundling refinement configs under one policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtModule {
    /// Module name.
    pub name: String,
    /// Lowering policy forwarded to `elynix-typed-ir`.
    pub policy: PolicyConstraint,
    /// Config units declared in the module.
    pub configs: Vec<RtConfig>,
}
