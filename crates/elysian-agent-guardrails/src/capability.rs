//! 7-bit capability lattice and high-stakes action authorization gate.

use crate::GuardrailError;

/// Individual capability bits recognized by the agent sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Capability {
    /// Read-only access to workspace files and status queries.
    ReadOnly = 1 << 0,
    /// Write access inside the agent workspace directory.
    WorkspaceWrite = 1 << 1,
    /// Modifying declarative system configuration files.
    SystemConfig = 1 << 2,
    /// Partitioning or formatting block devices.
    DiskPartition = 1 << 3,
    /// Enrolling or modifying UEFI Secure Boot keys.
    SecureBootEnroll = 1 << 4,
    /// Initiating outbound network requests.
    NetworkEgress = 1 << 5,
    /// Injecting synthetic keyboard/pointer input events.
    InputInject = 1 << 6,
}

/// Bitmask mask of all defined capability bits (`0x7F`).
pub const ALL_CAPABILITY_BITS: u8 = 0x7F;

/// Bitmask of high-stakes capabilities that require explicit HITL approval.
pub const HIGH_STAKES_CAP_BITS: u8 = 0x5C;

const _: () = assert!(
    HIGH_STAKES_CAP_BITS
        == (Capability::SystemConfig as u8)
            | (Capability::DiskPartition as u8)
            | (Capability::SecureBootEnroll as u8)
            | (Capability::InputInject as u8)
);

/// Bounded lattice element representing a set of granted or required capabilities.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapSet(u8);

impl CapSet {
    /// Empty capability set (bottom of the lattice).
    pub const EMPTY: Self = Self(0);

    /// Full capability set containing all defined bits.
    pub const ALL: Self = Self(ALL_CAPABILITY_BITS);

    /// Constructs a capability set masked to [`ALL_CAPABILITY_BITS`].
    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits & ALL_CAPABILITY_BITS)
    }

    /// Creates a singleton set holding one capability.
    pub const fn singleton(cap: Capability) -> Self {
        Self(cap as u8)
    }

    /// Returns the raw masked bit representation.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Lattice join (union).
    pub const fn union(self, other: Self) -> Self {
        Self((self.0 | other.0) & ALL_CAPABILITY_BITS)
    }

    /// Lattice meet (intersection).
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns `true` if `self` includes every capability in `other`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if `self` is a subset of `other`.
    pub const fn is_subset_of(self, other: Self) -> bool {
        other.contains(self)
    }

    /// Attenuates `self` by intersecting with `cap_limit` (never escalates).
    pub const fn attenuate(self, cap_limit: Self) -> Self {
        self.intersect(cap_limit)
    }

    /// Returns `true` if any high-stakes capability bit is set.
    pub const fn is_high_stakes(self) -> bool {
        (self.0 & HIGH_STAKES_CAP_BITS) != 0
    }

    /// Returns bits required by `required` that are absent from `self`.
    pub const fn missing_from(self, required: Self) -> u8 {
        required.0 & !self.0
    }
}

/// High-stakes action classes requiring explicit HITL token verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HighStakesAction {
    /// Read/write workspace operation not requiring HITL by itself.
    Standard,
    /// Rebuilding or mutating declarative system configuration.
    SystemConfigChange,
    /// Block-device partitioning or destructive pool operation.
    DiskPartitioning,
    /// Secure Boot PK/KEK/db enrollment or revocation.
    SecureBootEnrollment,
    /// Synthetic GUI/keyboard input injection.
    InputInjection,
}

impl HighStakesAction {
    /// Minimum capability set required by this action class.
    pub const fn required_caps(self) -> CapSet {
        match self {
            Self::Standard => CapSet::singleton(Capability::ReadOnly),
            Self::SystemConfigChange => CapSet::singleton(Capability::SystemConfig),
            Self::DiskPartitioning => CapSet::singleton(Capability::DiskPartition),
            Self::SecureBootEnrollment => CapSet::singleton(Capability::SecureBootEnroll),
            Self::InputInjection => CapSet::singleton(Capability::InputInject),
        }
    }

    /// Returns `true` when this action class demands a fresh HITL token.
    pub const fn requires_hitl(self) -> bool {
        !matches!(self, Self::Standard)
    }
}

/// Fail-closed authorization check enforcing both capability coverage and HITL gating.
pub const fn check_action_permitted(
    granted: CapSet,
    required: CapSet,
    action: HighStakesAction,
    has_valid_hitl: bool,
) -> Result<(), GuardrailError> {
    let effective_req = required.union(action.required_caps());
    let missing = granted.missing_from(effective_req);
    if missing != 0 {
        return Err(GuardrailError::MissingCapability {
            missing_bits: missing,
        });
    }
    if (action.requires_hitl() || effective_req.is_high_stakes()) && !has_valid_hitl {
        return Err(GuardrailError::HitlApprovalRequired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_lattice_and_hitl_gate() {
        let ro = CapSet::singleton(Capability::ReadOnly);
        let ws = CapSet::singleton(Capability::WorkspaceWrite);
        let both = ro.union(ws);
        assert!(both.contains(ro));
        assert!(both.contains(ws));
        assert!(ro.is_subset_of(both));
        assert_eq!(both.attenuate(ro), ro);
        assert!(!both.is_high_stakes());

        assert_eq!(
            check_action_permitted(both, ws, HighStakesAction::Standard, false),
            Ok(())
        );
        let disk = CapSet::singleton(Capability::DiskPartition);
        assert_eq!(
            check_action_permitted(both, disk, HighStakesAction::DiskPartitioning, true),
            Err(GuardrailError::MissingCapability {
                missing_bits: disk.bits()
            })
        );
        assert_eq!(
            check_action_permitted(disk, disk, HighStakesAction::DiskPartitioning, false),
            Err(GuardrailError::HitlApprovalRequired)
        );
        assert_eq!(
            check_action_permitted(
                disk.union(ro),
                disk,
                HighStakesAction::DiskPartitioning,
                true
            ),
            Ok(())
        );
    }
}
