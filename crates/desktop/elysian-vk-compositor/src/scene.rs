//! Dynamic-rendering scene graph, front-to-back occlusion culler, and effect
//! pipeline planner (Kawase blur, SDF rounded corners, drop shadow, HDR10
//! tone-mapping, and fractional scaling).

use crate::damage::DamageRegion;
use crate::geometry::Rect;

/// Compositing blend mode for a scene surface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlendMode {
    /// Fully opaque surface that occludes geometry behind it.
    Opaque,
    /// Premultiplied alpha-blended surface (does not occlude lower layers).
    PremultipliedAlpha,
}

/// Source color space of a surface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ColorSpace {
    /// Standard sRGB / Rec.709 SDR surface.
    Srgb,
    /// HDR10 ST.2084 PQ Rec.2020 surface requiring tone-mapping on SDR outputs.
    Hdr10Pq,
}

/// Optional visual effect parameters attached to a surface node.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SurfaceEffect {
    /// Rounded-corner SDF radius in logical pixels (`0` disables rounding).
    pub rounded_radius_px: u16,
    /// Dual-Kawase blur pass count (`0` disables blur).
    pub blur_passes: u8,
    /// Drop-shadow radius in logical pixels (`0` disables shadow).
    pub shadow_radius_px: u16,
    /// Horizontal drop-shadow offset in pixels.
    pub shadow_offset_x: i16,
    /// Vertical drop-shadow offset in pixels.
    pub shadow_offset_y: i16,
    /// Output scale factor in per-mille (`1000` = `1.0x`, `1500` = `1.5x`).
    pub scale_permille: u16,
}

impl SurfaceEffect {
    /// Return `true` when fractional scaling requires high-quality filter blit.
    #[must_use]
    pub const fn needs_fractional_scale(self) -> bool {
        self.scale_permille != 0 && self.scale_permille != 1000 && self.scale_permille != 2000
    }
}

/// Single renderable surface node inside a [`SceneGraph`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SceneNode {
    /// Stable compositor surface identifier.
    pub id: u64,
    /// Destination rectangle in output pixels.
    pub bounds: Rect,
    /// Stacking order (higher values are closer to the viewer).
    pub z_order: i32,
    /// Surface opacity/blending mode.
    pub blend: BlendMode,
    /// Surface color space.
    pub color_space: ColorSpace,
    /// Visual effects attached to this node.
    pub effect: SurfaceEffect,
    /// Whether the client explicitly damaged this node this frame.
    pub damaged: bool,
}

/// Ordered scene graph evaluated front-to-back during occlusion culling.
#[derive(Clone, Debug, Default)]
pub struct SceneGraph {
    nodes: Vec<SceneNode>,
}

impl SceneGraph {
    /// Create an empty scene graph.
    #[must_use]
    pub fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    /// Insert a surface node into the scene.
    pub fn push(&mut self, node: SceneNode) {
        self.nodes.push(node);
    }

    /// Borrow all registered nodes.
    #[must_use]
    pub fn nodes(&self) -> &[SceneNode] {
        &self.nodes
    }

    /// Clear all nodes.
    pub fn clear(&mut self) {
        self.nodes.clear();
    }
}

/// Result of front-to-back occlusion culling for one visible surface node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VisibleSurface {
    /// Source scene node metadata.
    pub node: SceneNode,
    /// Disjoint visible rectangles surviving occlusion culling.
    pub visible_rects: Vec<Rect>,
}

/// Dynamic-rendering pipeline variant emitted into a [`FrameGraph`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PipelineKind {
    /// Dual-Kawase blur pre-pass.
    KawaseBlur {
        /// Number of blur downsample/upsample passes.
        passes: u8,
    },
    /// Soft drop-shadow shader pass.
    DropShadow {
        /// Shadow radius in pixels.
        radius_px: u16,
    },
    /// Opaque fast-path surface blit.
    OpaqueSurface,
    /// Premultiplied alpha surface blend.
    BlendedSurface,
    /// Analytic SDF rounded-corner clip shader.
    RoundedRectSdf {
        /// Corner radius in pixels.
        radius_px: u16,
    },
    /// HDR10 ST.2084 PQ -> output color-space tone-mapping pass.
    Hdr10ToneMap,
    /// Fractional-scale filtered blit pass.
    FractionalScaleBlit {
        /// Scale factor in per-mille.
        scale_permille: u16,
    },
}

/// Attachment load behavior mapped onto `VK_KHR_dynamic_rendering`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoadOp {
    /// Clear the output target before drawing.
    Clear,
    /// Preserve existing swapchain target pixels (partial damage repaint).
    Load,
}

/// Single scheduled render pass inside a [`FrameGraph`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DrawPass {
    /// Surface identifier associated with this pass.
    pub surface_id: u64,
    /// Pipeline variant required for this pass.
    pub pipeline: PipelineKind,
    /// Scissor/render rectangles touched by this pass.
    pub rects: Vec<Rect>,
    /// Whether this pass uses `VK_EXT_descriptor_buffer` bindings.
    pub descriptor_buffer: bool,
}

/// Complete planned Vulkan 1.3/1.4 dynamic-rendering frame graph.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrameGraph {
    /// Target output dimensions.
    pub output: Rect,
    /// Dynamic-rendering attachment load operation (`Load` for partial damage).
    pub load_op: LoadOp,
    /// Ordered render passes (back-to-front draw order with pre-passes first).
    pub passes: Vec<DrawPass>,
    /// Number of scene nodes completely culled by opaque occluders.
    pub culled_nodes: usize,
    /// Number of scene nodes skipped because they do not intersect frame damage.
    pub undamaged_skipped: usize,
}

/// Perform front-to-back occlusion culling against `output`.
///
/// Nodes are sorted from highest `z_order` to lowest (tie-breaking on higher
/// `id`). Only `Opaque` nodes without rounded corners contribute to the
/// occluder set so alpha/rounded corners never clip visible background pixels.
#[must_use]
pub fn cull_front_to_back(scene: &SceneGraph, output: Rect) -> (Vec<VisibleSurface>, usize) {
    let mut ordered: Vec<SceneNode> = scene.nodes().to_vec();
    ordered.sort_by(|a, b| b.z_order.cmp(&a.z_order).then_with(|| b.id.cmp(&a.id)));

    let mut occluders: Vec<Rect> = Vec::new();
    let mut visible = Vec::new();
    let mut culled_nodes = 0usize;

    for node in ordered {
        let Some(clipped) = node.bounds.intersect(output) else {
            culled_nodes += 1;
            continue;
        };
        let mut remaining = vec![clipped];
        for &occ in &occluders {
            let mut next = Vec::with_capacity(remaining.len());
            for r in remaining {
                let (parts, count) = r.subtract(occ);
                for part in parts.into_iter().take(count).flatten() {
                    next.push(part);
                }
            }
            remaining = next;
            if remaining.is_empty() {
                break;
            }
        }
        if remaining.is_empty() {
            culled_nodes += 1;
            continue;
        }
        if node.blend == BlendMode::Opaque && node.effect.rounded_radius_px == 0 {
            occluders.push(clipped);
        }
        visible.push(VisibleSurface {
            node,
            visible_rects: remaining,
        });
    }
    (visible, culled_nodes)
}

/// Build an ordered dynamic-rendering [`FrameGraph`] for `scene` constrained to
/// `frame_damage`.
#[must_use]
pub fn plan_frame_graph(
    scene: &SceneGraph,
    output: Rect,
    frame_damage: &DamageRegion,
    output_is_hdr: bool,
    use_descriptor_buffer: bool,
) -> FrameGraph {
    let (mut visible, culled_nodes) = cull_front_to_back(scene, output);
    // Reverse from front-to-back culling order to back-to-front draw order.
    visible.reverse();

    let full_damage = frame_damage.rects().iter().any(|r| r.contains_rect(output));
    let load_op = if full_damage {
        LoadOp::Clear
    } else {
        LoadOp::Load
    };

    let mut passes = Vec::new();
    let mut undamaged_skipped = 0usize;

    for surface in visible {
        let mut touched = Vec::new();
        for vr in &surface.visible_rects {
            for dr in frame_damage.rects() {
                if let Some(hit) = vr.intersect(*dr) {
                    touched.push(hit);
                }
            }
        }
        if touched.is_empty() {
            undamaged_skipped += 1;
            continue;
        }
        let n = surface.node;
        if n.effect.blur_passes > 0 {
            passes.push(DrawPass {
                surface_id: n.id,
                pipeline: PipelineKind::KawaseBlur {
                    passes: n.effect.blur_passes,
                },
                rects: touched.clone(),
                descriptor_buffer: use_descriptor_buffer,
            });
        }
        if n.effect.shadow_radius_px > 0 {
            let shadow_rect = Rect::new(
                n.bounds
                    .x
                    .saturating_add(i32::from(n.effect.shadow_offset_x)),
                n.bounds
                    .y
                    .saturating_add(i32::from(n.effect.shadow_offset_y)),
                n.bounds.width,
                n.bounds.height,
            );
            let mut shadow_rects = Vec::new();
            for dr in frame_damage.rects() {
                if let Some(hit) = shadow_rect.intersect(*dr) {
                    shadow_rects.push(hit);
                }
            }
            if !shadow_rects.is_empty() {
                passes.push(DrawPass {
                    surface_id: n.id,
                    pipeline: PipelineKind::DropShadow {
                        radius_px: n.effect.shadow_radius_px,
                    },
                    rects: shadow_rects,
                    descriptor_buffer: use_descriptor_buffer,
                });
            }
        }

        let base_pipeline = if n.effect.rounded_radius_px > 0 {
            PipelineKind::RoundedRectSdf {
                radius_px: n.effect.rounded_radius_px,
            }
        } else if n.blend == BlendMode::Opaque {
            PipelineKind::OpaqueSurface
        } else {
            PipelineKind::BlendedSurface
        };
        passes.push(DrawPass {
            surface_id: n.id,
            pipeline: base_pipeline,
            rects: touched.clone(),
            descriptor_buffer: use_descriptor_buffer,
        });

        if n.color_space == ColorSpace::Hdr10Pq && !output_is_hdr {
            passes.push(DrawPass {
                surface_id: n.id,
                pipeline: PipelineKind::Hdr10ToneMap,
                rects: touched.clone(),
                descriptor_buffer: use_descriptor_buffer,
            });
        }
        if n.effect.needs_fractional_scale() {
            passes.push(DrawPass {
                surface_id: n.id,
                pipeline: PipelineKind::FractionalScaleBlit {
                    scale_permille: n.effect.scale_permille,
                },
                rects: touched,
                descriptor_buffer: use_descriptor_buffer,
            });
        }
    }

    FrameGraph {
        output,
        load_op,
        passes,
        culled_nodes,
        undamaged_skipped,
    }
}
