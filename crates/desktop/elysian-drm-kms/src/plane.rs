//! KMS plane descriptors, rectangle geometry, direct-scanout solver, and plane allocator.

use crate::KmsError;
use crate::edid::{ColorSpace, DisplayMode};
use crate::formats::{DrmModifier, FormatModifierEntry, FramebufferSpec};

/// Hardware role classification for a DRM/KMS plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlaneKind {
    /// Primary scanout plane backing a CRTC mode.
    Primary,
    /// Dedicated hardware cursor plane.
    Cursor,
    /// Optional overlay plane for zero-copy video or game surfaces.
    Overlay,
}

/// Axis-aligned rectangle in integer pixel coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    /// Horizontal origin in pixels.
    pub x: i32,
    /// Vertical origin in pixels.
    pub y: i32,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

impl Rect {
    /// Returns `true` when either dimension is zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// Returns `true` when the rectangle lies completely inside `[0, bounds_w) x [0, bounds_h)`.
    #[must_use]
    pub const fn fits_within(&self, bounds_w: u32, bounds_h: u32) -> bool {
        if self.x < 0 || self.y < 0 {
            return false;
        }
        let x0 = self.x as i64;
        let y0 = self.y as i64;
        let Some(x1) = x0.checked_add(self.width as i64) else {
            return false;
        };
        let Some(y1) = y0.checked_add(self.height as i64) else {
            return false;
        };
        x1 <= bounds_w as i64 && y1 <= bounds_h as i64
    }

    /// Returns `true` when two non-empty rectangles overlap.
    #[must_use]
    pub const fn intersects(&self, other: &Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        let Some(ax1) = (self.x as i64).checked_add(self.width as i64) else {
            return false;
        };
        let Some(ay1) = (self.y as i64).checked_add(self.height as i64) else {
            return false;
        };
        let Some(bx1) = (other.x as i64).checked_add(other.width as i64) else {
            return false;
        };
        let Some(by1) = (other.y as i64).checked_add(other.height as i64) else {
            return false;
        };
        let overlap_x = (self.x as i64) < bx1 && (other.x as i64) < ax1;
        let overlap_y = (self.y as i64) < by1 && (other.y as i64) < ay1;
        overlap_x && overlap_y
    }
}

/// Capabilities advertised by a hardware DRM/KMS plane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsPlane {
    /// Unique plane identifier (`> 0`).
    pub plane_id: u32,
    /// Plane role.
    pub kind: PlaneKind,
    /// Bitmask of CRTC indices this plane can be attached to.
    pub possible_crtcs_mask: u32,
    /// Mutually paired `(fourcc, modifier)` combinations accepted by the plane.
    pub supported_formats: Vec<FormatModifierEntry>,
    /// Whether the plane supports hardware scaling between `src` and `dst`.
    pub supports_scaling: bool,
    /// Whether the plane supports hardware rotation or reflection.
    pub supports_rotation: bool,
    /// Whether the plane accepts HDR10 BT.2020 PQ buffers.
    pub supports_hdr10: bool,
    /// Whether the plane accepts protected media framebuffers.
    pub supports_protected: bool,
}

impl KmsPlane {
    /// Returns `true` when `entry` is valid and listed in `supported_formats`.
    #[must_use]
    pub fn supports_format(&self, entry: FormatModifierEntry) -> bool {
        entry.modifier.is_valid() && self.supported_formats.contains(&entry)
    }

    /// Returns `true` when this plane can bind to CRTC bit index `crtc_index`.
    #[must_use]
    pub const fn can_bind_crtc_index(&self, crtc_index: u8) -> bool {
        crtc_index < 32 && (self.possible_crtcs_mask & (1u32 << crtc_index)) != 0
    }
}

/// Binding of a framebuffer and geometry onto a single KMS plane for one commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaneAssignment {
    /// Assigned plane identifier.
    pub plane_id: u32,
    /// Owning CRTC identifier.
    pub crtc_id: u32,
    /// Bound framebuffer descriptor.
    pub fb: FramebufferSpec,
    /// Source crop rectangle within the framebuffer.
    pub src: Rect,
    /// Destination rectangle within the active CRTC mode.
    pub dst: Rect,
    /// Stacking order (`0` for primary, ascending for overlays/cursor).
    pub zpos: u8,
    /// Whether hardware rotation is requested.
    pub rotated: bool,
    /// Whether per-pixel alpha blending is requested.
    pub alpha_blended: bool,
}

/// Candidate client surface evaluated for zero-copy direct scanout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SurfaceCandidate {
    /// Client framebuffer descriptor.
    pub fb: FramebufferSpec,
    /// Source crop rectangle within the framebuffer.
    pub src: Rect,
    /// Destination rectangle on the output.
    pub dst: Rect,
    /// Whether the client surface covers the entire output unclipped.
    pub is_fullscreen: bool,
    /// Whether another surface occludes this surface from above.
    pub has_overlay_above: bool,
    /// Whether the surface requires rotation or reflection.
    pub rotated: bool,
    /// Whether the surface requires blending with a layer underneath.
    pub alpha_blended: bool,
}

/// Reason a candidate surface fell back from direct scanout to compositing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScanoutRejectReason {
    /// Framebuffer metadata failed validation.
    InvalidFramebuffer,
    /// Surface does not cover the full CRTC output mode.
    NotFullscreen,
    /// Another visible layer sits above this surface.
    OccludedByOverlay,
    /// Plane does not support the framebuffer's `(fourcc, modifier)` pair.
    UnsupportedFormatModifier,
    /// Source and destination dimensions differ on a plane without scaling.
    ScalingUnsupported,
    /// Rotation was requested on a plane without rotation support.
    RotationUnsupported,
    /// Protected media buffer requires a protected-capable plane.
    ProtectedUnsupported,
    /// BT.2020 PQ buffer requires an HDR10-capable output and plane.
    HdrUnsupported,
    /// Source or destination rectangle is empty or out of bounds.
    OutOfBounds,
}

/// Result returned by [`solve_direct_scanout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectScanoutDecision {
    /// Surface can be presented directly on the given hardware plane.
    Eligible {
        /// Selected hardware plane identifier.
        plane_id: u32,
        /// Accepted DMA-BUF modifier.
        modifier: DrmModifier,
    },
    /// Surface must be composited before scanout for the reported reason.
    FallbackToComposite(ScanoutRejectReason),
}

/// Evaluates whether `candidate` can bypass GPU composition on `plane`.
#[must_use]
pub fn solve_direct_scanout(
    plane: &KmsPlane,
    output_mode: &DisplayMode,
    output_hdr10: bool,
    candidate: &SurfaceCandidate,
) -> DirectScanoutDecision {
    if candidate.fb.validate().is_err() {
        return DirectScanoutDecision::FallbackToComposite(ScanoutRejectReason::InvalidFramebuffer);
    }
    if !candidate.is_fullscreen
        || candidate.dst.x != 0
        || candidate.dst.y != 0
        || candidate.dst.width != output_mode.width
        || candidate.dst.height != output_mode.height
    {
        return DirectScanoutDecision::FallbackToComposite(ScanoutRejectReason::NotFullscreen);
    }
    if candidate.has_overlay_above {
        return DirectScanoutDecision::FallbackToComposite(ScanoutRejectReason::OccludedByOverlay);
    }
    if !plane.supports_format(candidate.fb.format_entry()) {
        return DirectScanoutDecision::FallbackToComposite(
            ScanoutRejectReason::UnsupportedFormatModifier,
        );
    }
    if candidate.src.is_empty()
        || candidate.dst.is_empty()
        || !candidate
            .src
            .fits_within(candidate.fb.width, candidate.fb.height)
        || !candidate
            .dst
            .fits_within(output_mode.width, output_mode.height)
    {
        return DirectScanoutDecision::FallbackToComposite(ScanoutRejectReason::OutOfBounds);
    }
    let scaled =
        candidate.src.width != candidate.dst.width || candidate.src.height != candidate.dst.height;
    if scaled && !plane.supports_scaling {
        return DirectScanoutDecision::FallbackToComposite(ScanoutRejectReason::ScalingUnsupported);
    }
    if candidate.rotated && !plane.supports_rotation {
        return DirectScanoutDecision::FallbackToComposite(
            ScanoutRejectReason::RotationUnsupported,
        );
    }
    if candidate.fb.protected && !plane.supports_protected {
        return DirectScanoutDecision::FallbackToComposite(
            ScanoutRejectReason::ProtectedUnsupported,
        );
    }
    if candidate.fb.color_space == ColorSpace::Bt2020Pq && (!output_hdr10 || !plane.supports_hdr10)
    {
        return DirectScanoutDecision::FallbackToComposite(ScanoutRejectReason::HdrUnsupported);
    }
    DirectScanoutDecision::Eligible {
        plane_id: plane.plane_id,
        modifier: candidate.fb.modifier,
    }
}

/// Bundled inputs for allocating primary, cursor, and overlay planes on one CRTC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaneAllocationRequest {
    /// Target CRTC identifier.
    pub crtc_id: u32,
    /// Target CRTC bit index (`0..MAX_KMS_CRTC`).
    pub crtc_index: u8,
    /// Active CRTC display mode.
    pub mode: DisplayMode,
    /// Whether HDR10 PQ output is enabled on this CRTC.
    pub hdr10_active: bool,
    /// Required primary plane framebuffer.
    pub primary_fb: FramebufferSpec,
    /// Optional hardware cursor framebuffer and destination rectangle.
    pub cursor_fb: Option<(FramebufferSpec, Rect)>,
    /// Optional overlay framebuffers and destination rectangles in stacking order.
    pub overlay_fbs: Vec<(FramebufferSpec, Rect)>,
}

fn plane_matches_fb(
    plane: &KmsPlane,
    kind: PlaneKind,
    crtc_index: u8,
    hdr10_active: bool,
    fb: &FramebufferSpec,
    dst: Rect,
    mode: &DisplayMode,
) -> bool {
    if plane.kind != kind || !plane.can_bind_crtc_index(crtc_index) {
        return false;
    }
    if !plane.supports_format(fb.format_entry()) {
        return false;
    }
    if dst.is_empty() || !dst.fits_within(mode.width, mode.height) {
        return false;
    }
    if fb.protected && !plane.supports_protected {
        return false;
    }
    if fb.color_space == ColorSpace::Bt2020Pq && (!hdr10_active || !plane.supports_hdr10) {
        return false;
    }
    let scaled = fb.width != dst.width || fb.height != dst.height;
    if scaled && !plane.supports_scaling {
        return false;
    }
    true
}

/// Allocates non-overlapping primary, cursor, and overlay planes for a single CRTC.
pub fn allocate_planes_for_crtc(
    planes: &[KmsPlane],
    already_used_plane_ids: &[u32],
    req: &PlaneAllocationRequest,
) -> Result<Vec<PlaneAssignment>, KmsError> {
    req.mode.validate()?;
    req.primary_fb.validate()?;
    if req.crtc_index as usize >= crate::MAX_KMS_CRTC {
        return Err(KmsError::InvalidCommit);
    }

    let mut used: Vec<u32> = already_used_plane_ids.to_vec();
    let mut assignments =
        Vec::with_capacity(1 + usize::from(req.cursor_fb.is_some()) + req.overlay_fbs.len());

    let primary_dst = Rect {
        x: 0,
        y: 0,
        width: req.mode.width,
        height: req.mode.height,
    };
    let primary_plane = planes
        .iter()
        .find(|p| {
            !used.contains(&p.plane_id)
                && plane_matches_fb(
                    p,
                    PlaneKind::Primary,
                    req.crtc_index,
                    req.hdr10_active,
                    &req.primary_fb,
                    primary_dst,
                    &req.mode,
                )
        })
        .ok_or(KmsError::PlaneUnavailable)?;
    used.push(primary_plane.plane_id);
    assignments.push(PlaneAssignment {
        plane_id: primary_plane.plane_id,
        crtc_id: req.crtc_id,
        fb: req.primary_fb,
        src: Rect {
            x: 0,
            y: 0,
            width: req.primary_fb.width,
            height: req.primary_fb.height,
        },
        dst: primary_dst,
        zpos: 0,
        rotated: false,
        alpha_blended: !req.primary_fb.opaque,
    });

    let mut next_zpos: u8 = 1;
    for (fb, dst) in &req.overlay_fbs {
        fb.validate()?;
        let overlay = planes
            .iter()
            .find(|p| {
                !used.contains(&p.plane_id)
                    && plane_matches_fb(
                        p,
                        PlaneKind::Overlay,
                        req.crtc_index,
                        req.hdr10_active,
                        fb,
                        *dst,
                        &req.mode,
                    )
            })
            .ok_or(KmsError::PlaneUnavailable)?;
        used.push(overlay.plane_id);
        assignments.push(PlaneAssignment {
            plane_id: overlay.plane_id,
            crtc_id: req.crtc_id,
            fb: *fb,
            src: Rect {
                x: 0,
                y: 0,
                width: fb.width,
                height: fb.height,
            },
            dst: *dst,
            zpos: next_zpos,
            rotated: false,
            alpha_blended: !fb.opaque,
        });
        next_zpos = next_zpos.saturating_add(1);
    }

    if let Some((cursor_fb, cursor_dst)) = req.cursor_fb {
        cursor_fb.validate()?;
        let cursor = planes
            .iter()
            .find(|p| {
                !used.contains(&p.plane_id)
                    && plane_matches_fb(
                        p,
                        PlaneKind::Cursor,
                        req.crtc_index,
                        req.hdr10_active,
                        &cursor_fb,
                        cursor_dst,
                        &req.mode,
                    )
            })
            .ok_or(KmsError::PlaneUnavailable)?;
        used.push(cursor.plane_id);
        assignments.push(PlaneAssignment {
            plane_id: cursor.plane_id,
            crtc_id: req.crtc_id,
            fb: cursor_fb,
            src: Rect {
                x: 0,
                y: 0,
                width: cursor_fb.width,
                height: cursor_fb.height,
            },
            dst: cursor_dst,
            zpos: next_zpos,
            rotated: false,
            alpha_blended: !cursor_fb.opaque,
        });
    }

    if assignments.len() > crate::MAX_KMS_PLANES {
        return Err(KmsError::LimitExceeded);
    }
    Ok(assignments)
}
