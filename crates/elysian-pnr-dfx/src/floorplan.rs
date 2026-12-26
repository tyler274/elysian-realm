//! Partial Reconfiguration (PR/DFX) floorplanner and frame-span validation.

use alloc::vec::Vec;

/// Maximum number of reconfigurable partitions supported per floorplan.
pub const MAX_PARTITIONS: usize = 16;

/// Maximum inclusive coordinate accepted on either floorplan axis.
pub const MAX_GRID_DIM: u32 = 4096;

/// Default frame-address alignment granularity for configuration frames.
pub const DEFAULT_FRAME_ALIGN: u32 = 8;

/// Maximum number of configuration frame words tracked in one floorplan.
pub const MAX_FRAME_WORDS: u32 = 65_536;

/// Inclusive 2D tile rectangle on the FPGA fabric grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    /// Minimum X tile coordinate (inclusive).
    pub x0: u32,
    /// Minimum Y tile coordinate (inclusive).
    pub y0: u32,
    /// Maximum X tile coordinate (inclusive).
    pub x1: u32,
    /// Maximum Y tile coordinate (inclusive).
    pub y1: u32,
}

impl Rect {
    /// Returns `true` when `x0 <= x1` and `y0 <= y1`.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.x0 <= self.x1 && self.y0 <= self.y1
    }

    /// Returns `true` when `(x, y)` lies inside or on the border of `self`.
    #[must_use]
    pub const fn contains_point(self, x: u32, y: u32) -> bool {
        self.is_valid() && x >= self.x0 && x <= self.x1 && y >= self.y0 && y <= self.y1
    }

    /// Returns `true` when `inner` lies completely within `self`.
    #[must_use]
    pub const fn contains_rect(self, inner: Rect) -> bool {
        self.is_valid()
            && inner.is_valid()
            && inner.x0 >= self.x0
            && inner.x1 <= self.x1
            && inner.y0 >= self.y0
            && inner.y1 <= self.y1
    }

    /// Returns `true` when `self` and `other` share at least one tile.
    #[must_use]
    pub const fn overlaps(self, other: Rect) -> bool {
        rects_overlap(
            self.x0, self.y0, self.x1, self.y1, other.x0, other.y0, other.x1, other.y1,
        )
    }

    /// Returns `true` when `(x, y)` lies strictly on the perimeter of `self`.
    #[must_use]
    pub const fn is_on_perimeter(self, x: u32, y: u32) -> bool {
        is_on_rect_perimeter(self.x0, self.y0, self.x1, self.y1, x, y)
    }
}

/// Pure scalar rectangle overlap check over inclusive coordinates.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub const fn rects_overlap(
    ax0: u32,
    ay0: u32,
    ax1: u32,
    ay1: u32,
    bx0: u32,
    by0: u32,
    bx1: u32,
    by1: u32,
) -> bool {
    if ax0 > ax1 || ay0 > ay1 || bx0 > bx1 || by0 > by1 {
        return false;
    }
    ax0 <= bx1 && bx0 <= ax1 && ay0 <= by1 && by0 <= ay1
}

/// Pure scalar perimeter membership check for an inclusive rectangle.
#[must_use]
pub const fn is_on_rect_perimeter(x0: u32, y0: u32, x1: u32, y1: u32, x: u32, y: u32) -> bool {
    if x0 > x1 || y0 > y1 {
        return false;
    }
    if x < x0 || x > x1 || y < y0 || y > y1 {
        return false;
    }
    x == x0 || x == x1 || y == y0 || y == y1
}

/// Half-open 1D configuration frame span `[base, base + len)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameSpan {
    /// Starting configuration frame address (inclusive).
    pub base: u32,
    /// Number of contiguous frame words in this span.
    pub len: u32,
}

impl FrameSpan {
    /// Returns the checked exclusive end address, or `None` on overflow.
    #[must_use]
    pub const fn end_checked(self) -> Option<u32> {
        self.base.checked_add(self.len)
    }

    /// Returns `true` when `len > 0` and `base + len` does not overflow.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.len > 0 && self.end_checked().is_some()
    }

    /// Returns `true` when `base` and `len` are both multiples of `align`.
    #[must_use]
    pub const fn is_aligned(self, align: u32) -> bool {
        is_frame_aligned(self.base, self.len, align)
    }

    /// Returns `true` when `frame` falls inside `[base, base + len)`.
    #[must_use]
    pub const fn contains_frame(self, frame: u32) -> bool {
        match self.end_checked() {
            Some(end) => frame >= self.base && frame < end,
            None => false,
        }
    }

    /// Returns `true` when `self` and `other` share at least one frame word.
    #[must_use]
    pub const fn overlaps(self, other: FrameSpan) -> bool {
        spans_overlap(self.base, self.len, other.base, other.len)
    }
}

/// Pure scalar frame-span alignment check.
#[must_use]
pub const fn is_frame_aligned(base: u32, len: u32, align: u32) -> bool {
    if align == 0 || len == 0 {
        return false;
    }
    base.checked_add(len).is_some() && base.is_multiple_of(align) && len.is_multiple_of(align)
}

/// Pure scalar overlap check for two half-open frame spans.
#[must_use]
pub const fn spans_overlap(a_base: u32, a_len: u32, b_base: u32, b_len: u32) -> bool {
    let Some(a_end) = a_base.checked_add(a_len) else {
        return false;
    };
    let Some(b_end) = b_base.checked_add(b_len) else {
        return false;
    };
    if a_len == 0 || b_len == 0 {
        return false;
    }
    a_base < b_end && b_base < a_end
}

/// Resource site quota assigned to a reconfigurable partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SiteQuota {
    /// Lookup-table site count.
    pub luts: u32,
    /// Flip-flop site count.
    pub ffs: u32,
    /// Block-RAM site count.
    pub brams: u32,
    /// DSP slice count.
    pub dsps: u32,
}

impl SiteQuota {
    /// Returns `true` when at least one resource site is allocated.
    #[must_use]
    pub const fn is_non_empty(self) -> bool {
        self.luts > 0 || self.ffs > 0 || self.brams > 0 || self.dsps > 0
    }
}

/// Specification of one Reconfigurable Partition (RP) pblock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionSpec {
    /// Unique partition identifier (must be non-zero).
    pub id: u32,
    /// 2D fabric pblock bounding rectangle (inclusive).
    pub region: Rect,
    /// Disjoint 1D configuration frame span owned by this partition.
    pub frames: FrameSpan,
    /// Clock region index hosting this partition.
    pub clock_region: u32,
    /// Fabric site quota reserved inside `region`.
    pub quota: SiteQuota,
}

/// Complete PR/DFX device floorplan covering static logic and all RPs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceFloorplan {
    /// Full FPGA fabric grid rectangle (inclusive).
    pub grid: Rect,
    /// Total configuration frame words on the device.
    pub total_frames: u32,
    /// Required frame alignment granularity (`> 0`).
    pub frame_align: u32,
    /// Frame span reserved exclusively for immutable static logic.
    pub static_frames: FrameSpan,
    /// Reconfigurable partitions carved out of the fabric.
    pub partitions: Vec<PartitionSpec>,
}

/// Owner classification for one configuration frame word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameOwner {
    /// Frame belongs exclusively to the immutable static shell.
    Static,
    /// Frame belongs exclusively to the identified reconfigurable partition.
    Partition(u32),
    /// Frame is unassigned (writes are rejected fail-closed).
    Unassigned,
}

/// Floorplan validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloorplanError {
    /// Device grid rectangle is invalid or exceeds `MAX_GRID_DIM`.
    InvalidGrid,
    /// `total_frames` is zero or exceeds `MAX_FRAME_WORDS`, or `frame_align == 0`.
    InvalidFrameSpace,
    /// Floorplan defines more than `MAX_PARTITIONS` partitions.
    TooManyPartitions,
    /// Static or partition frame span is empty, overflows, or exceeds `total_frames`.
    InvalidFrameSpan,
    /// Static or partition frame span violates `frame_align`.
    MisalignedFrameSpan,
    /// Partition identifier is zero or duplicated.
    InvalidPartitionId(u32),
    /// Partition rectangle is empty or invalid.
    EmptyRegion(u32),
    /// Partition rectangle extends outside the device grid.
    OutOfBounds(u32),
    /// Partition quota allocates zero sites.
    ZeroQuota(u32),
    /// Partition frame span overlaps the static shell's frame span.
    OverlapsStaticFrames(u32),
    /// Two partitions overlap in 2D tile space or 1D frame space.
    OverlapsPartition(u32, u32),
}

/// Validates a PR/DFX device floorplan fail-closed.
///
/// Guarantees that:
/// - `grid` is valid and bounded by `MAX_GRID_DIM`;
/// - `static_frames` is valid, aligned, and within `[0, total_frames)`;
/// - every RP has a unique non-zero ID, valid non-empty in-bounds `region`,
///   non-empty `quota`, aligned in-bounds `frames`, zero overlap with
///   `static_frames`, and pairwise disjointness in both tile space and frame
///   space.
pub fn validate_floorplan(fp: &DeviceFloorplan) -> Result<(), FloorplanError> {
    if !fp.grid.is_valid() || fp.grid.x1 > MAX_GRID_DIM || fp.grid.y1 > MAX_GRID_DIM {
        return Err(FloorplanError::InvalidGrid);
    }
    if fp.total_frames == 0 || fp.total_frames > MAX_FRAME_WORDS || fp.frame_align == 0 {
        return Err(FloorplanError::InvalidFrameSpace);
    }
    if fp.partitions.len() > MAX_PARTITIONS {
        return Err(FloorplanError::TooManyPartitions);
    }
    let Some(static_end) = fp.static_frames.end_checked() else {
        return Err(FloorplanError::InvalidFrameSpan);
    };
    if !fp.static_frames.is_valid() || static_end > fp.total_frames {
        return Err(FloorplanError::InvalidFrameSpan);
    }
    if !fp.static_frames.is_aligned(fp.frame_align) {
        return Err(FloorplanError::MisalignedFrameSpan);
    }

    for (i, p) in fp.partitions.iter().enumerate() {
        if p.id == 0 {
            return Err(FloorplanError::InvalidPartitionId(0));
        }
        if !p.region.is_valid() {
            return Err(FloorplanError::EmptyRegion(p.id));
        }
        if !fp.grid.contains_rect(p.region) {
            return Err(FloorplanError::OutOfBounds(p.id));
        }
        if !p.quota.is_non_empty() {
            return Err(FloorplanError::ZeroQuota(p.id));
        }
        let Some(p_end) = p.frames.end_checked() else {
            return Err(FloorplanError::InvalidFrameSpan);
        };
        if !p.frames.is_valid() || p_end > fp.total_frames {
            return Err(FloorplanError::InvalidFrameSpan);
        }
        if !p.frames.is_aligned(fp.frame_align) {
            return Err(FloorplanError::MisalignedFrameSpan);
        }
        if p.frames.overlaps(fp.static_frames) {
            return Err(FloorplanError::OverlapsStaticFrames(p.id));
        }

        for q in &fp.partitions[..i] {
            if p.id == q.id {
                return Err(FloorplanError::InvalidPartitionId(p.id));
            }
            if p.region.overlaps(q.region) || p.frames.overlaps(q.frames) {
                return Err(FloorplanError::OverlapsPartition(q.id, p.id));
            }
        }
    }

    Ok(())
}

/// Classifies ownership of `frame` under a validated floorplan.
///
/// Static ownership always takes precedence fail-closed so a corrupted or
/// unvalidated floorplan can never misclassify a static frame as writable.
#[must_use]
pub fn classify_frame_owner(fp: &DeviceFloorplan, frame: u32) -> FrameOwner {
    if fp.static_frames.contains_frame(frame) {
        return FrameOwner::Static;
    }
    for p in &fp.partitions {
        if p.frames.contains_frame(frame) {
            return FrameOwner::Partition(p.id);
        }
    }
    FrameOwner::Unassigned
}
