//! Pure-safe `#![no_std]` OpenZFS 2.3+ feature compatibility registry,
//! fail-closed read-only/read-write mount safety policy, and existing-pool
//! vdev label/uberblock anti-clobber detector.
//!
//! This crate never opens block devices or mutates pools. All inspection
//! operates purely on caller-supplied byte slices with `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]
#![no_std]
#![warn(missing_docs)]

pub mod features;
pub mod label;
pub mod policy;

#[cfg(kani)]
mod kani_proofs;

pub use features::{
    ALL_KNOWN_FEATURES, CYRENE_AGENTS_FEATURES, CYRENE_AGENTS_PROFILE, CYRENE_RPOOL_FEATURES,
    CYRENE_RPOOL_PROFILE, FOR_WRITE_GATE_MASK, FeatureBitmask, FeatureId, FeatureParity,
    PoolProfile, ZfsFeatureInfo, find_feature_by_name,
};
pub use label::{
    ExistingPoolDetection, NvlistSummary, UBERBLOCK_MAGIC, UBERBLOCK_SIZE, UberblockSummary,
    VDEV_LABEL_SIZE, VDEV_NVLIST_OFFSET, VDEV_NVLIST_SIZE, VDEV_UBERBLOCK_OFFSET,
    VDEV_UBERBLOCK_RING_SIZE, detect_existing_zpool, detect_existing_zpool_in_label,
    detect_existing_zpool_in_uberblock_ring, parse_uberblock_at,
};
pub use policy::{
    InstallerTargetDecision, MountAccess, MountDecision, MountDeniedReason, MountSafetyPolicy,
    PoolLockState, evaluate_installer_target,
};
