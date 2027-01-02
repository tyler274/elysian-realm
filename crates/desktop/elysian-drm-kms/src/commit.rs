//! Atomic DRM/KMS commit planner with `TEST_ONLY`, modeset, and `syncobj` checks.

use std::collections::{BTreeMap, BTreeSet};

use crate::edid::{ColorSpace, DisplayMode, Hdr10Metadata};
use crate::plane::{KmsPlane, PlaneAssignment};
use crate::sync::{SyncobjPoint, SyncobjRegistry};
use crate::vrr::{VrrConfig, VrrPlan, plan_vrr_frame};
use crate::{KmsError, MAX_KMS_CRTC, MAX_KMS_PLANES};

/// Flags governing atomic commit execution (`DRM_MODE_ATOMIC_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommitFlags {
    /// Validate only; perform zero state mutation.
    pub test_only: bool,
    /// Permit CRTC enable/disable, mode, or HDR10 metadata transitions.
    pub allow_modeset: bool,
    /// Request non-blocking flip submission.
    pub non_blocking: bool,
    /// Permit asynchronous tearing flips when VRR is enabled.
    pub allow_tearing: bool,
}

/// Desired state for a single CRTC within an [`AtomicCommitPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrtcCommit {
    /// Target CRTC identifier (`> 0`).
    pub crtc_id: u32,
    /// Bit index in [`KmsPlane::possible_crtcs_mask`] (`0..MAX_KMS_CRTC`).
    pub crtc_index: u8,
    /// Whether the CRTC scanout pipeline should be active.
    pub active: bool,
    /// Requested timing mode.
    pub mode: DisplayMode,
    /// Optional HDR10 PQ metadata active on this CRTC.
    pub hdr10: Option<Hdr10Metadata>,
    /// Optional VRR pacing configuration.
    pub vrr: Option<VrrConfig>,
    /// Desired frame duration in nanoseconds (used when `vrr` is set).
    pub desired_frame_ns: u64,
    /// Current monotonic timestamp in nanoseconds (used when `vrr` is set).
    pub now_ns: u64,
    /// Planes bound to this CRTC.
    pub planes: Vec<PlaneAssignment>,
    /// Optional explicit out-fence `syncobj` timeline point submitted on commit.
    pub out_fence_syncobj: Option<SyncobjPoint>,
}

/// Multi-CRTC atomic commit plan submitted to [`AtomicCommitPlanner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtomicCommitPlan {
    /// Execution flags.
    pub flags: CommitFlags,
    /// Per-CRTC desired states.
    pub crtcs: Vec<CrtcCommit>,
    /// Global explicit acquire fences that must already be signaled.
    pub in_fences: Vec<SyncobjPoint>,
}

/// Summary receipt returned after validating or applying an atomic commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitReceipt {
    /// Commit sequence number (`next_sequence` on `test_only`, committed sequence otherwise).
    pub sequence: u64,
    /// `true` when state was mutated; `false` for `test_only` commits.
    pub applied: bool,
    /// Whether a modeset transition was detected.
    pub modeset_performed: bool,
    /// Number of active CRTCs in this commit.
    pub active_crtc_count: usize,
    /// Total plane assignments validated in this commit.
    pub plane_count: usize,
    /// Planned VRR deadlines keyed by `crtc_id`.
    pub vrr_plans: Vec<(u32, VrrPlan)>,
    /// Explicit out-fence points validated (and submitted when `applied` is `true`).
    pub submitted_out_fences: Vec<SyncobjPoint>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CrtcState {
    active: bool,
    mode: DisplayMode,
    hdr10: Option<Hdr10Metadata>,
}

/// Stateful atomic DRM/KMS validator and commit sequencer.
#[derive(Clone, Debug, Default)]
pub struct AtomicCommitPlanner {
    planes: BTreeMap<u32, KmsPlane>,
    crtc_states: BTreeMap<u32, CrtcState>,
    next_sequence: u64,
}

impl AtomicCommitPlanner {
    /// Creates a new planner starting at sequence `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            planes: BTreeMap::new(),
            crtc_states: BTreeMap::new(),
            next_sequence: 1,
        }
    }

    /// Registers a hardware plane descriptor bounded by [`MAX_KMS_PLANES`].
    pub fn register_plane(&mut self, plane: KmsPlane) -> Result<(), KmsError> {
        if plane.plane_id == 0 {
            return Err(KmsError::UnknownPlane);
        }
        if self.planes.contains_key(&plane.plane_id) {
            return Err(KmsError::DuplicateId);
        }
        if self.planes.len() >= MAX_KMS_PLANES {
            return Err(KmsError::LimitExceeded);
        }
        self.planes.insert(plane.plane_id, plane);
        Ok(())
    }

    /// Returns the number of registered hardware planes.
    #[must_use]
    pub fn plane_count(&self) -> usize {
        self.planes.len()
    }

    /// Returns the number of committed atomic updates applied so far.
    #[must_use]
    pub const fn committed_count(&self) -> u64 {
        self.next_sequence.saturating_sub(1)
    }

    /// Returns the last committed mode for `crtc_id`, if any.
    #[must_use]
    pub fn crtc_mode(&self, crtc_id: u32) -> Option<DisplayMode> {
        self.crtc_states.get(&crtc_id).map(|s| s.mode)
    }

    /// Atomically validates `plan` and applies it unless `plan.flags.test_only` is set.
    pub fn validate_and_commit(
        &mut self,
        plan: &AtomicCommitPlan,
        syncobjs: &mut SyncobjRegistry,
    ) -> Result<CommitReceipt, KmsError> {
        if plan.crtcs.is_empty() {
            return Err(KmsError::InvalidCommit);
        }
        if plan.crtcs.len() > MAX_KMS_CRTC {
            return Err(KmsError::LimitExceeded);
        }
        for &fence in &plan.in_fences {
            if !syncobjs.is_signaled(fence)? {
                return Err(KmsError::FenceNotReady);
            }
        }

        let mut seen_crtcs: BTreeSet<u32> = BTreeSet::new();
        let mut seen_planes: BTreeSet<u32> = BTreeSet::new();
        let mut total_planes = 0usize;
        let mut active_crtc_count = 0usize;
        let mut modeset_required = false;
        let mut vrr_plans: Vec<(u32, VrrPlan)> = Vec::new();
        let mut out_fences: Vec<SyncobjPoint> = Vec::new();

        for crtc in &plan.crtcs {
            if crtc.crtc_id == 0 || usize::from(crtc.crtc_index) >= MAX_KMS_CRTC {
                return Err(KmsError::InvalidCommit);
            }
            if !seen_crtcs.insert(crtc.crtc_id) {
                return Err(KmsError::DuplicateId);
            }
            crtc.mode.validate()?;
            if let Some(hdr) = crtc.hdr10 {
                hdr.validate()?;
            }
            if crtc.active {
                active_crtc_count += 1;
            } else if !crtc.planes.is_empty() {
                return Err(KmsError::InvalidCommit);
            }

            let next_state = CrtcState {
                active: crtc.active,
                mode: crtc.mode,
                hdr10: crtc.hdr10,
            };
            match self.crtc_states.get(&crtc.crtc_id) {
                Some(prev) if *prev == next_state => {}
                Some(_) => modeset_required = true,
                None if crtc.active => modeset_required = true,
                None => {}
            }

            if let Some(vrr_cfg) = crtc.vrr {
                let vrr_plan = plan_vrr_frame(
                    &vrr_cfg,
                    crtc.mode.refresh_mhz,
                    crtc.now_ns,
                    crtc.desired_frame_ns,
                    plan.flags.allow_tearing,
                )?;
                vrr_plans.push((crtc.crtc_id, vrr_plan));
            }

            if let Some(out_fence) = crtc.out_fence_syncobj {
                out_fences.push(out_fence);
            }

            for pa in &crtc.planes {
                total_planes += 1;
                if total_planes > MAX_KMS_PLANES {
                    return Err(KmsError::LimitExceeded);
                }
                if pa.crtc_id != crtc.crtc_id {
                    return Err(KmsError::InvalidCommit);
                }
                if !seen_planes.insert(pa.plane_id) {
                    return Err(KmsError::DuplicateId);
                }
                let plane = self
                    .planes
                    .get(&pa.plane_id)
                    .ok_or(KmsError::UnknownPlane)?;
                if !plane.can_bind_crtc_index(crtc.crtc_index) {
                    return Err(KmsError::PlaneUnavailable);
                }
                pa.fb.validate()?;
                if !plane.supports_format(pa.fb.format_entry()) {
                    return Err(KmsError::UnsupportedModifier);
                }
                if pa.src.is_empty()
                    || pa.dst.is_empty()
                    || !pa.src.fits_within(pa.fb.width, pa.fb.height)
                    || !pa.dst.fits_within(crtc.mode.width, crtc.mode.height)
                {
                    return Err(KmsError::InvalidCommit);
                }
                let scaled = pa.src.width != pa.dst.width || pa.src.height != pa.dst.height;
                if scaled && !plane.supports_scaling {
                    return Err(KmsError::PlaneUnavailable);
                }
                if pa.rotated && !plane.supports_rotation {
                    return Err(KmsError::PlaneUnavailable);
                }
                if pa.fb.protected && !plane.supports_protected {
                    return Err(KmsError::PlaneUnavailable);
                }
                if pa.fb.color_space == ColorSpace::Bt2020Pq
                    && (crtc.hdr10.is_none() || !plane.supports_hdr10)
                {
                    return Err(KmsError::PlaneUnavailable);
                }
                if matches!(pa.fb.explicit_fence, Some(acquire) if !syncobjs.is_signaled(acquire)?)
                {
                    return Err(KmsError::FenceNotReady);
                }
            }
        }

        if modeset_required && !plan.flags.allow_modeset {
            return Err(KmsError::ModesetRequired);
        }

        // Pre-validate every out-fence against a staged clone so failures stay atomic.
        let mut staged_syncobjs = syncobjs.clone();
        for &out_fence in &out_fences {
            staged_syncobjs.submit(out_fence)?;
        }

        let seq = if self.next_sequence == 0 {
            1
        } else {
            self.next_sequence
        };

        if plan.flags.test_only {
            return Ok(CommitReceipt {
                sequence: seq,
                applied: false,
                modeset_performed: modeset_required,
                active_crtc_count,
                plane_count: total_planes,
                vrr_plans,
                submitted_out_fences: out_fences,
            });
        }

        *syncobjs = staged_syncobjs;
        for crtc in &plan.crtcs {
            self.crtc_states.insert(
                crtc.crtc_id,
                CrtcState {
                    active: crtc.active,
                    mode: crtc.mode,
                    hdr10: crtc.hdr10,
                },
            );
        }
        self.next_sequence = seq.saturating_add(1);

        Ok(CommitReceipt {
            sequence: seq,
            applied: true,
            modeset_performed: modeset_required,
            active_crtc_count,
            plane_count: total_planes,
            vrr_plans,
            submitted_out_fences: out_fences,
        })
    }
}
