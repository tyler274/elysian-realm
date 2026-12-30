//! Die, floorplan, and ILA viewport culling and bounded render IR.

use alloc::vec::Vec;

/// Maximum emitted render commands per viewport frame.
pub const MAX_RENDER_COMMANDS: usize = 4_096;

/// Axis-aligned rectangle in die coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TileRect {
    /// Left coordinate.
    pub x: u32,
    /// Top coordinate.
    pub y: u32,
    /// Rectangle width.
    pub w: u32,
    /// Rectangle height.
    pub h: u32,
    /// Logical tile/resource category tag.
    pub kind_tag: u16,
}

/// Active die viewport bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DieBounds {
    /// Left edge.
    pub x: u32,
    /// Top edge.
    pub y: u32,
    /// Viewport width.
    pub w: u32,
    /// Viewport height.
    pub h: u32,
}

/// ILA trigger marker placed inside the viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IlaMarker {
    /// Trigger timestamp in picoseconds.
    pub ts_ps: u64,
    /// Probe channel identifier.
    pub channel: u16,
}

/// Single deterministic viewport render command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderCommand {
    /// Draw a visible die tile rectangle.
    DrawTile(TileRect),
    /// Draw an ILA trigger marker line.
    DrawIlaMarker(IlaMarker),
}

/// Bounded render batch for a single viewport frame.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderBatch {
    /// Emitted commands (`<= MAX_RENDER_COMMANDS`).
    pub commands: Vec<RenderCommand>,
    /// `true` if additional visible items were truncated at [`MAX_RENDER_COMMANDS`].
    pub truncated: bool,
}

/// Overflow-safe axis-aligned rectangle intersection test.
#[must_use]
pub fn rects_intersect(a: TileRect, b: DieBounds) -> bool {
    let Some(ax2) = a.x.checked_add(a.w) else {
        return true;
    };
    let Some(ay2) = a.y.checked_add(a.h) else {
        return true;
    };
    let Some(bx2) = b.x.checked_add(b.w) else {
        return true;
    };
    let Some(by2) = b.y.checked_add(b.h) else {
        return true;
    };
    a.x < bx2 && ax2 > b.x && a.y < by2 && ay2 > b.y
}

/// Culls tiles against `viewport` and caps emitted commands at [`MAX_RENDER_COMMANDS`].
#[must_use]
pub fn build_tile_batch(
    tiles: &[TileRect],
    markers: &[IlaMarker],
    viewport: DieBounds,
) -> RenderBatch {
    let mut batch = RenderBatch::default();
    for &t in tiles {
        if !rects_intersect(t, viewport) {
            continue;
        }
        if batch.commands.len() >= MAX_RENDER_COMMANDS {
            batch.truncated = true;
            return batch;
        }
        batch.commands.push(RenderCommand::DrawTile(t));
    }
    for &m in markers {
        if batch.commands.len() >= MAX_RENDER_COMMANDS {
            batch.truncated = true;
            return batch;
        }
        batch.commands.push(RenderCommand::DrawIlaMarker(m));
    }
    batch
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn culls_outside_tiles_and_keeps_visible_tiles() {
        let vp = DieBounds {
            x: 0,
            y: 0,
            w: 100,
            h: 100,
        };
        let tiles = [
            TileRect {
                x: 10,
                y: 10,
                w: 20,
                h: 20,
                kind_tag: 1,
            },
            TileRect {
                x: 200,
                y: 200,
                w: 20,
                h: 20,
                kind_tag: 2,
            },
        ];
        let markers = [IlaMarker {
            ts_ps: 500,
            channel: 0,
        }];
        let batch = build_tile_batch(&tiles, &markers, vp);
        assert_eq!(batch.commands.len(), 2);
        assert!(!batch.truncated);
    }
}
