//! Output geometry, Quick Tile placement, and magnetic edge snapping.

use crate::KwinError;

/// Maximum snapping threshold in logical pixels.
pub const MAX_SNAP_DISTANCE: u32 = 128;

/// Signed 2D logical point.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Point {
    /// Horizontal coordinate in logical pixels.
    pub x: i32,
    /// Vertical coordinate in logical pixels.
    pub y: i32,
}

/// Unsigned 2D logical size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Size {
    /// Width in logical pixels.
    pub width: u32,
    /// Height in logical pixels.
    pub height: u32,
}

/// Axis-aligned rectangle in global logical compositor coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    /// Left edge in logical pixels.
    pub x: i32,
    /// Top edge in logical pixels.
    pub y: i32,
    /// Width in logical pixels.
    pub width: u32,
    /// Height in logical pixels.
    pub height: u32,
}

impl Rect {
    /// Creates a new rectangle.
    pub const fn new(x: i32, y: i32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Returns the right edge computed with saturating arithmetic.
    pub const fn right(self) -> i32 {
        self.x.saturating_add(i32_from_u32_sat(self.width))
    }

    /// Returns the bottom edge computed with saturating arithmetic.
    pub const fn bottom(self) -> i32 {
        self.y.saturating_add(i32_from_u32_sat(self.height))
    }

    /// Returns `true` when both width and height are non-zero.
    pub const fn is_non_empty(self) -> bool {
        self.width > 0 && self.height > 0
    }

    /// Returns `true` when `point` falls inside `[x, right) x [y, bottom)`.
    pub const fn contains_point(self, point: Point) -> bool {
        point.x >= self.x && point.x < self.right() && point.y >= self.y && point.y < self.bottom()
    }

    /// Returns `true` when `self` and `other` have non-empty overlap.
    pub const fn intersects(self, other: Self) -> bool {
        if !self.is_non_empty() || !other.is_non_empty() {
            return false;
        }
        self.x < other.right()
            && self.right() > other.x
            && self.y < other.bottom()
            && self.bottom() > other.y
    }

    /// Returns `true` when `self` lies completely within `bounds`.
    pub const fn is_within(self, bounds: Self) -> bool {
        self.x >= bounds.x
            && self.y >= bounds.y
            && self.right() <= bounds.right()
            && self.bottom() <= bounds.bottom()
    }
}

/// Logical description of a connected monitor output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputInfo {
    /// Connector name (for example `DP-1`).
    pub name: String,
    /// Full output geometry in global logical coordinates.
    pub geometry: Rect,
    /// Usable work area excluding panels/docks.
    pub work_area: Rect,
    /// Scale factor in permille (`1000` = `1.0x`, `1500` = `1.5x`).
    pub scale_permille: u32,
    /// Refresh rate in millihertz (`60000` = `60 Hz`).
    pub refresh_mhz: u32,
    /// Whether the output supports VRR/Adaptive Sync.
    pub vrr_capable: bool,
    /// Whether the output supports HDR10 output.
    pub hdr_capable: bool,
}

impl OutputInfo {
    /// Creates a standard single-output description whose work area equals its geometry.
    pub fn new(name: impl Into<String>, geometry: Rect) -> Result<Self, KwinError> {
        let name = name.into();
        if name.is_empty() || name.len() > 64 {
            return Err(KwinError::InvalidConfig("output name length out of bounds"));
        }
        if !geometry.is_non_empty() {
            return Err(KwinError::InvalidGeometry(
                "output geometry must be non-empty",
            ));
        }
        Ok(Self {
            name,
            geometry,
            work_area: geometry,
            scale_permille: 1000,
            refresh_mhz: 60_000,
            vrr_capable: false,
            hdr_capable: false,
        })
    }
}

/// KWin-style Quick Tile placement zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickTileZone {
    /// Untiled floating placement.
    None,
    /// Left half of the work area.
    Left,
    /// Right half of the work area.
    Right,
    /// Top half of the work area.
    Top,
    /// Bottom half of the work area.
    Bottom,
    /// Upper-left quadrant.
    TopLeft,
    /// Upper-right quadrant.
    TopRight,
    /// Lower-left quadrant.
    BottomLeft,
    /// Lower-right quadrant.
    BottomRight,
    /// Full work area.
    Maximize,
}

impl QuickTileZone {
    /// Parses a CLI/IPC zone token.
    pub fn parse(raw: &str) -> Result<Self, KwinError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "float" | "untile" => Ok(Self::None),
            "left" => Ok(Self::Left),
            "right" => Ok(Self::Right),
            "top" => Ok(Self::Top),
            "bottom" => Ok(Self::Bottom),
            "top-left" | "topleft" => Ok(Self::TopLeft),
            "top-right" | "topright" => Ok(Self::TopRight),
            "bottom-left" | "bottomleft" => Ok(Self::BottomLeft),
            "bottom-right" | "bottomright" => Ok(Self::BottomRight),
            "max" | "maximize" | "maximized" => Ok(Self::Maximize),
            _ => Err(KwinError::InvalidCommand("unknown quick-tile zone")),
        }
    }

    /// Returns the canonical lowercase zone name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Left => "left",
            Self::Right => "right",
            Self::Top => "top",
            Self::Bottom => "bottom",
            Self::TopLeft => "top-left",
            Self::TopRight => "top-right",
            Self::BottomLeft => "bottom-left",
            Self::BottomRight => "bottom-right",
            Self::Maximize => "maximize",
        }
    }
}

/// Computes the target geometry for `zone` inside `work_area`.
///
/// Odd widths/heights assign the extra pixel to the trailing edge so adjacent
/// halves and quadrants tile cleanly without gaps or overlap.
pub const fn compute_quick_tile(work_area: Rect, zone: QuickTileZone) -> Rect {
    let half_w = work_area.width / 2;
    let rem_w = work_area.width - half_w;
    let half_h = work_area.height / 2;
    let rem_h = work_area.height - half_h;
    let mid_x = work_area.x.saturating_add(i32_from_u32_sat(half_w));
    let mid_y = work_area.y.saturating_add(i32_from_u32_sat(half_h));

    match zone {
        QuickTileZone::None | QuickTileZone::Maximize => work_area,
        QuickTileZone::Left => Rect::new(work_area.x, work_area.y, half_w, work_area.height),
        QuickTileZone::Right => Rect::new(mid_x, work_area.y, rem_w, work_area.height),
        QuickTileZone::Top => Rect::new(work_area.x, work_area.y, work_area.width, half_h),
        QuickTileZone::Bottom => Rect::new(work_area.x, mid_y, work_area.width, rem_h),
        QuickTileZone::TopLeft => Rect::new(work_area.x, work_area.y, half_w, half_h),
        QuickTileZone::TopRight => Rect::new(mid_x, work_area.y, rem_w, half_h),
        QuickTileZone::BottomLeft => Rect::new(work_area.x, mid_y, half_w, rem_h),
        QuickTileZone::BottomRight => Rect::new(mid_x, mid_y, rem_w, rem_h),
    }
}

/// Flags indicating which edges snapped during a magnetic move operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnapEdges {
    /// Snapped on the left edge.
    pub left: bool,
    /// Snapped on the right edge.
    pub right: bool,
    /// Snapped on the top edge.
    pub top: bool,
    /// Snapped on the bottom edge.
    pub bottom: bool,
}

/// Clamps `rect` so its top-left origin lies inside `bounds` and its size does
/// not exceed `bounds` when `bounds` is non-empty.
pub const fn clamp_to_bounds(rect: Rect, bounds: Rect) -> Rect {
    if !bounds.is_non_empty() {
        return rect;
    }
    let width = if rect.width > bounds.width {
        bounds.width
    } else {
        rect.width
    };
    let height = if rect.height > bounds.height {
        bounds.height
    } else {
        rect.height
    };
    let max_x = bounds.right().saturating_sub(i32_from_u32_sat(width));
    let max_y = bounds.bottom().saturating_sub(i32_from_u32_sat(height));
    let x = if rect.x < bounds.x {
        bounds.x
    } else if rect.x > max_x {
        max_x
    } else {
        rect.x
    };
    let y = if rect.y < bounds.y {
        bounds.y
    } else if rect.y > max_y {
        max_y
    } else {
        rect.y
    };
    Rect::new(x, y, width, height)
}

/// Applies magnetic edge snapping to `candidate` against `work_area` edges and
/// peer window rectangles, returning the adjusted rectangle and snapped flags.
pub fn apply_magnetic_snap(
    candidate: Rect,
    work_area: Rect,
    peers: &[Rect],
    threshold: u32,
) -> (Rect, SnapEdges) {
    let thresh = i64::from(threshold.min(MAX_SNAP_DISTANCE));
    let mut best_x: Option<(i64, bool)> = None;
    let mut best_y: Option<(i64, bool)> = None;

    let try_axis =
        |slot: &mut Option<(i64, bool)>, cand_edge: i32, target_edge: i32, is_start: bool| {
            let delta = i64::from(target_edge) - i64::from(cand_edge);
            let abs_d = delta.abs();
            if abs_d <= thresh && slot.is_none_or(|(cur, _)| abs_d < cur.abs()) {
                *slot = Some((delta, is_start));
            }
        };

    try_axis(&mut best_x, candidate.x, work_area.x, true);
    try_axis(&mut best_x, candidate.right(), work_area.right(), false);
    try_axis(&mut best_y, candidate.y, work_area.y, true);
    try_axis(&mut best_y, candidate.bottom(), work_area.bottom(), false);

    for peer in peers {
        if !peer.is_non_empty() {
            continue;
        }
        let v_overlap = candidate.y < peer.bottom() && candidate.bottom() > peer.y;
        let h_overlap = candidate.x < peer.right() && candidate.right() > peer.x;
        if v_overlap {
            try_axis(&mut best_x, candidate.x, peer.right(), true);
            try_axis(&mut best_x, candidate.right(), peer.x, false);
        }
        if h_overlap {
            try_axis(&mut best_y, candidate.y, peer.bottom(), true);
            try_axis(&mut best_y, candidate.bottom(), peer.y, false);
        }
    }

    let mut edges = SnapEdges::default();
    let snapped_x = match best_x {
        Some((dx, is_left)) => {
            edges.left = is_left;
            edges.right = !is_left;
            candidate.x.saturating_add(dx as i32)
        }
        None => candidate.x,
    };
    let snapped_y = match best_y {
        Some((dy, is_top)) => {
            edges.top = is_top;
            edges.bottom = !is_top;
            candidate.y.saturating_add(dy as i32)
        }
        None => candidate.y,
    };
    let adjusted = clamp_to_bounds(
        Rect::new(snapped_x, snapped_y, candidate.width, candidate.height),
        work_area,
    );
    (adjusted, edges)
}

/// Converts a `u32` extent to `i32`, saturating at `i32::MAX`.
pub const fn i32_from_u32_sat(value: u32) -> i32 {
    if value > i32::MAX as u32 {
        i32::MAX
    } else {
        value as i32
    }
}
