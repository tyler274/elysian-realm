//! Clean-room atomic DRM/KMS commit planner, plane allocator, direct-scanout solver, VRR pacer, and EDID/HDR10 metadata layout (`DAB-3667`, Milestone M66.2).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;

pub mod commit;
pub mod edid;
pub mod formats;
pub mod plane;
pub mod sync;
pub mod vrr;

#[cfg(kani)]
mod kani_proofs;

pub use commit::{AtomicCommitPlan, AtomicCommitPlanner, CommitFlags, CommitReceipt, CrtcCommit};
pub use edid::{
    ColorSpace, DisplayMode, EdidInfo, Hdr10Metadata, OutputPlacement, compute_dpi, parse_edid,
    validate_monitor_layout,
};
pub use formats::{
    DrmFourcc, DrmModifier, FormatModifierEntry, FramebufferSpec, negotiate_format_modifier,
};
pub use plane::{
    DirectScanoutDecision, KmsPlane, PlaneAllocationRequest, PlaneAssignment, PlaneKind, Rect,
    ScanoutRejectReason, SurfaceCandidate, allocate_planes_for_crtc, solve_direct_scanout,
};
pub use sync::{MAX_SYNCOBJS, SyncobjPoint, SyncobjRegistry, TimelineSyncobj};
pub use vrr::{MAX_LFC_MULTIPLIER, VrrConfig, VrrPlan, plan_vrr_frame};

/// Maximum active CRTC display pipelines supported in one atomic commit.
pub const MAX_KMS_CRTC: usize = 8;
/// Maximum primary, cursor, and overlay planes tracked per commit.
pub const MAX_KMS_PLANES: usize = 32;
/// Maximum parsed EDID descriptor block size in bytes.
pub const MAX_EDID_BYTES: usize = 512;

/// Errors returned by DRM/KMS validation, planning, and `syncobj` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KmsError {
    /// Framebuffer dimensions, identifier, or stride are invalid.
    InvalidFramebuffer,
    /// DMA-BUF modifier is invalid or unsupported by the target plane.
    UnsupportedModifier,
    /// Checked integer arithmetic overflowed.
    Overflow,
    /// Display mode, scale factor, or VRR frequency range is invalid.
    InvalidMode,
    /// EDID header, block length, checksum, or timing descriptor is invalid.
    InvalidEdid,
    /// HDR10 static metadata coordinates or luminance bounds are invalid.
    InvalidHdrMetadata,
    /// Configured capacity bound was exceeded.
    LimitExceeded,
    /// Duplicate CRTC, plane, or `syncobj` identifier was supplied.
    DuplicateId,
    /// Two placed outputs overlap in logical desktop coordinates.
    OverlappingOutputs,
    /// Explicit `syncobj` timeline point moved backwards.
    TimelineRegression,
    /// Explicit `syncobj` handle is zero or not registered.
    InvalidSyncobj,
    /// Referenced plane identifier is zero or not registered.
    UnknownPlane,
    /// No compatible free hardware plane can satisfy the request.
    PlaneUnavailable,
    /// Commit requires a modeset transition but `allow_modeset` is `false`.
    ModesetRequired,
    /// Required explicit acquire fence has not yet signaled.
    FenceNotReady,
    /// Atomic commit request is structurally invalid.
    InvalidCommit,
}

impl fmt::Display for KmsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidFramebuffer => "invalid framebuffer specification",
            Self::UnsupportedModifier => "unsupported DMA-BUF format modifier",
            Self::Overflow => "integer overflow in KMS geometry or stride",
            Self::InvalidMode => "invalid display mode, scale, or VRR bounds",
            Self::InvalidEdid => "invalid EDID payload or checksum",
            Self::InvalidHdrMetadata => "invalid HDR10 static metadata",
            Self::LimitExceeded => "KMS capacity limit exceeded",
            Self::DuplicateId => "duplicate KMS object identifier",
            Self::OverlappingOutputs => "overlapping monitor layout outputs",
            Self::TimelineRegression => "syncobj timeline point regressed",
            Self::InvalidSyncobj => "invalid or unregistered syncobj handle",
            Self::UnknownPlane => "unknown KMS plane identifier",
            Self::PlaneUnavailable => "no compatible KMS plane available",
            Self::ModesetRequired => "atomic commit requires allow_modeset",
            Self::FenceNotReady => "explicit acquire fence not signaled",
            Self::InvalidCommit => "invalid atomic commit plan",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for KmsError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaffold_bounds_are_nonzero() {
        assert!(MAX_KMS_CRTC > 0);
        assert!(MAX_KMS_PLANES > 0);
        assert!(MAX_EDID_BYTES > 0);
    }
}
