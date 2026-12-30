//! Fail-closed mount safety policy and installer anti-clobber gate.

use crate::features::{
    ALL_KNOWN_FEATURES, FOR_WRITE_GATE_MASK, FeatureBitmask, FeatureId, FeatureParity,
    find_feature_by_name,
};
use crate::label::ExistingPoolDetection;

/// Effective mount access level granted by [`MountSafetyPolicy::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountAccess {
    /// Every active feature has verified read and write parity.
    ReadWriteAllowed,
    /// Safe for read-only inspection; read-write mount is strictly refused.
    ReadOnlyOnly,
    /// Active features include unsupported or unknown flags; refuse mount entirely.
    Refused,
}

/// Specific reason returned when a requested mount mode is denied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountDeniedReason {
    /// One or more active `for_write` features lack verified read-write parity.
    WriteParityMissing {
        /// Bitmask of blocking `for_write` features.
        blocking_mask: FeatureBitmask,
    },
    /// One or more active features are unknown to this compatibility registry.
    UnknownActiveFeatures {
        /// Count of unrecognized active features.
        count: u32,
    },
    /// One or more active features are unsupported even for read-only access.
    UnsupportedReadFeatures {
        /// Bitmask of unsupported features.
        blocking_mask: FeatureBitmask,
    },
}

/// Complete mount compatibility decision returned by [`MountSafetyPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountDecision {
    /// Maximum permitted access mode.
    pub access: MountAccess,
    /// Active `for_write` features blocking read-write access.
    pub blocking_write_mask: FeatureBitmask,
    /// Active features lacking even read-only support.
    pub blocking_read_mask: FeatureBitmask,
    /// Number of unrecognized active features.
    pub unknown_active_count: u32,
}

impl MountDecision {
    /// Validates whether a mount request (`requested_rw`) may proceed.
    pub const fn authorize_mount(self, requested_rw: bool) -> Result<(), MountDeniedReason> {
        match self.access {
            MountAccess::ReadWriteAllowed => Ok(()),
            MountAccess::ReadOnlyOnly => {
                if requested_rw {
                    Err(MountDeniedReason::WriteParityMissing {
                        blocking_mask: self.blocking_write_mask,
                    })
                } else {
                    Ok(())
                }
            }
            MountAccess::Refused => {
                if self.unknown_active_count > 0 {
                    Err(MountDeniedReason::UnknownActiveFeatures {
                        count: self.unknown_active_count,
                    })
                } else {
                    Err(MountDeniedReason::UnsupportedReadFeatures {
                        blocking_mask: self.blocking_read_mask,
                    })
                }
            }
        }
    }
}

/// Policy encoding verified read-write parity for each known OpenZFS feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountSafetyPolicy {
    /// Bitmask of features whose read-write on-disk path is verified.
    pub verified_rw_mask: FeatureBitmask,
    /// Bitmask of features whose read-only path is verified.
    pub verified_ro_mask: FeatureBitmask,
}

impl MountSafetyPolicy {
    /// Default conservative Elysia policy: every `for_write`-gated feature
    /// (`block_cloning`, `block_cloning_endian`, `zilsaxattr`, `log_spacemap`,
    /// `large_dnode`, `vdev_zaps_v2`, `head_errlog`, `encryption`) is capped at
    /// `ReadOnlyOnly` until full write parity is verified.
    #[must_use]
    pub const fn elysia_default() -> Self {
        let mut rw = 0u32;
        let mut ro = 0u32;
        let mut i = 0;
        while i < ALL_KNOWN_FEATURES.len() {
            let f = ALL_KNOWN_FEATURES[i];
            match f.elysia_parity {
                FeatureParity::VerifiedReadWrite => {
                    rw |= f.id.bit();
                    ro |= f.id.bit();
                }
                FeatureParity::ReadOnlyOnly => {
                    ro |= f.id.bit();
                }
                FeatureParity::Unsupported => {}
            }
            i += 1;
        }
        Self {
            verified_rw_mask: FeatureBitmask(rw),
            verified_ro_mask: FeatureBitmask(ro),
        }
    }

    /// Returns `true` if the policy claims verified RW parity for `id`.
    #[must_use]
    pub const fn is_rw_verified(self, id: FeatureId) -> bool {
        self.verified_rw_mask.contains(id)
    }

    /// Evaluates mount safety from a pre-parsed active feature bitmask and unknown count.
    #[must_use]
    pub const fn evaluate(
        self,
        active_features: FeatureBitmask,
        unknown_active_count: u32,
    ) -> MountDecision {
        // Any unrecognized active feature fails closed to Refused.
        if unknown_active_count > 0 {
            return MountDecision {
                access: MountAccess::Refused,
                blocking_write_mask: active_features.intersect(FeatureBitmask(FOR_WRITE_GATE_MASK)),
                blocking_read_mask: FeatureBitmask::EMPTY,
                unknown_active_count,
            };
        }

        // Check read-only compatibility for every active feature.
        let unverified_ro = active_features.0 & !self.verified_ro_mask.0;
        if unverified_ro != 0 {
            return MountDecision {
                access: MountAccess::Refused,
                blocking_write_mask: FeatureBitmask(active_features.0 & !self.verified_rw_mask.0),
                blocking_read_mask: FeatureBitmask(unverified_ro),
                unknown_active_count: 0,
            };
        }

        // Any active feature lacking verified RW parity, or any feature inside
        // FOR_WRITE_GATE_MASK, unconditionally forces ReadOnlyOnly (hard floor
        // even if a caller constructs a custom policy with extra RW bits).
        let blocking_write = active_features.0 & (!self.verified_rw_mask.0 | FOR_WRITE_GATE_MASK);
        if blocking_write != 0 {
            return MountDecision {
                access: MountAccess::ReadOnlyOnly,
                blocking_write_mask: FeatureBitmask(blocking_write),
                blocking_read_mask: FeatureBitmask::EMPTY,
                unknown_active_count: 0,
            };
        }

        MountDecision {
            access: MountAccess::ReadWriteAllowed,
            blocking_write_mask: FeatureBitmask::EMPTY,
            blocking_read_mask: FeatureBitmask::EMPTY,
            unknown_active_count: 0,
        }
    }

    /// Evaluates mount safety from OpenZFS feature names and immediately
    /// authorizes (or denies) the requested `requested_rw` mode.
    pub fn check_import_matrix<'a>(
        self,
        names: impl IntoIterator<Item = &'a str>,
        requested_rw: bool,
    ) -> Result<MountDecision, MountDeniedReason> {
        let decision = self.evaluate_named(names);
        decision.authorize_mount(requested_rw)?;
        Ok(decision)
    }

    /// Evaluates mount safety directly from OpenZFS feature name or GUID strings.
    #[must_use]
    pub fn evaluate_named<'a>(self, names: impl IntoIterator<Item = &'a str>) -> MountDecision {
        let mut active = FeatureBitmask::EMPTY;
        let mut unknown = 0u32;
        for name in names {
            match find_feature_by_name(name) {
                Some(info) => active = active.with(info.id),
                None => unknown = unknown.saturating_add(1),
            }
        }
        self.evaluate(active, unknown)
    }
}

/// Anti-clobber lock state assigned to a disk after label/uberblock inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolLockState {
    /// No ZFS vdev label or uberblock signature detected.
    Unclaimed,
    /// Existing ZFS pool detected; installers MUST mark this device **LOCKED**.
    LockedExistingPool,
}

/// Decision returned by [`evaluate_installer_target`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallerTargetDecision {
    /// Device has no detected ZFS pool and caller explicitly acknowledged scratch use.
    AllowScratch,
    /// Device is unclaimed, waiting for explicit user scratch confirmation.
    RequireScratchAck,
    /// Device contains an existing ZFS pool; refused even if caller passed an ack flag.
    RefuseLockedPool,
}

/// Enforces anti-clobber refusal for any device carrying an existing ZFS pool fingerprint.
///
/// Even when `explicit_scratch_ack == true`, a detected pool ALWAYS returns
/// [`InstallerTargetDecision::RefuseLockedPool`].
#[must_use]
pub const fn evaluate_installer_target(
    detection: &ExistingPoolDetection,
    explicit_scratch_ack: bool,
) -> InstallerTargetDecision {
    match detection {
        ExistingPoolDetection::Detected { .. } => InstallerTargetDecision::RefuseLockedPool,
        ExistingPoolDetection::Clean => {
            if explicit_scratch_ack {
                InstallerTargetDecision::AllowScratch
            } else {
                InstallerTargetDecision::RequireScratchAck
            }
        }
    }
}
