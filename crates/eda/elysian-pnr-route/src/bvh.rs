// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `VK_KHR_ray_query`-shaped 3D routing-grid BVH interface and deterministic
//! pure-CPU iterative traversal engine (`DAB-1442`).
//!
//! Uses bounded explicit traversal stacks (zero recursion) and integer fixed-point
//! bounding boxes so traversal is deterministic, `#![no_std]`, and immune to
//! stack-overflow DoS on adversarial routing grids.

use alloc::vec;
use alloc::vec::Vec;

use crate::graph::{GridCoord, RoutingGraph, RoutingNodeId};

/// Maximum BVH traversal stack depth (guarantees bounded non-recursive execution).
pub const MAX_BVH_STACK_DEPTH: usize = 64;

/// Maximum leaves returned by a single overlap query.
pub const MAX_BVH_QUERY_HITS: usize = 4096;

/// Axis-aligned 3D integer bounding box (`min <= max` per axis when valid).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aabb3D {
    /// Minimum inclusive corner.
    pub min: GridCoord,
    /// Maximum inclusive corner.
    pub max: GridCoord,
}

impl Aabb3D {
    /// Construct a single-voxel box around `c`.
    #[inline]
    #[must_use]
    pub const fn point(c: GridCoord) -> Self {
        Self { min: c, max: c }
    }

    /// Returns `true` when `min <= max` on all three axes.
    #[inline]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.min.x <= self.max.x && self.min.y <= self.max.y && self.min.z <= self.max.z
    }

    /// Compute the smallest box enclosing `self` and `other`.
    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        let min_x = if self.min.x < other.min.x {
            self.min.x
        } else {
            other.min.x
        };
        let min_y = if self.min.y < other.min.y {
            self.min.y
        } else {
            other.min.y
        };
        let min_z = if self.min.z < other.min.z {
            self.min.z
        } else {
            other.min.z
        };
        let max_x = if self.max.x > other.max.x {
            self.max.x
        } else {
            other.max.x
        };
        let max_y = if self.max.y > other.max.y {
            self.max.y
        } else {
            other.max.y
        };
        let max_z = if self.max.z > other.max.z {
            self.max.z
        } else {
            other.max.z
        };
        Self {
            min: GridCoord {
                x: min_x,
                y: min_y,
                z: min_z,
            },
            max: GridCoord {
                x: max_x,
                y: max_y,
                z: max_z,
            },
        }
    }

    /// Closed-interval overlap test along all three axes.
    #[inline]
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.min.x <= other.max.x
            && other.min.x <= self.max.x
            && self.min.y <= other.max.y
            && other.min.y <= self.max.y
            && self.min.z <= other.max.z
            && other.min.z <= self.max.z
    }

    /// Returns `true` if `p` falls inside or on the boundary of `self`.
    #[inline]
    #[must_use]
    pub const fn contains(self, p: GridCoord) -> bool {
        p.x >= self.min.x
            && p.x <= self.max.x
            && p.y >= self.min.y
            && p.y <= self.max.y
            && p.z >= self.min.z
            && p.z <= self.max.z
    }

    /// Longest axis (`0 = X`, `1 = Y`, `2 = Z`) for balanced median splits.
    #[inline]
    #[must_use]
    pub const fn longest_axis(self) -> u8 {
        let dx = self.max.x.saturating_sub(self.min.x);
        let dy = self.max.y.saturating_sub(self.min.y);
        let dz = self.max.z.saturating_sub(self.min.z);
        if dx >= dy && dx >= dz {
            0
        } else if dy >= dz {
            1
        } else {
            2
        }
    }
}

/// Axis-aligned ray query matching the `VK_KHR_ray_query` congestion probe contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingRay {
    /// Starting grid voxel.
    pub origin: GridCoord,
    /// Step direction per axis (`-1`, `0`, or `+1`).
    pub dir: (i8, i8, i8),
    /// Maximum integer step count along the ray (`>= 0`).
    pub max_steps: u32,
}

/// Closest leaf hit returned by [`RoutingBvh::ray_query_first_hit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BvhHit {
    /// Routing node struck by the ray.
    pub node: RoutingNodeId,
    /// Distance in ray steps from `origin`.
    pub step: u32,
}

/// Internal or leaf node in the flat-array [`RoutingBvh`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BvhNode {
    /// Tight bounding box enclosing this subtree.
    pub bounds: Aabb3D,
    /// `Some(node_id)` for a leaf; `None` for an interior node.
    pub leaf: Option<RoutingNodeId>,
    /// Left child index (interior nodes only).
    pub left: u32,
    /// Right child index (interior nodes only).
    pub right: u32,
}

/// Flat-array 3D BVH over [`RoutingGraph`] nodes (built iteratively, queried iteratively).
#[derive(Debug, Clone)]
pub struct RoutingBvh {
    nodes: Vec<BvhNode>,
    root: Option<u32>,
}

impl RoutingBvh {
    /// Build a balanced median-split BVH over all nodes in `graph` without recursion.
    #[must_use]
    pub fn build(graph: &RoutingGraph) -> Self {
        let count = graph.node_count();
        if count == 0 {
            return Self {
                nodes: Vec::new(),
                root: None,
            };
        }
        let mut items: Vec<(RoutingNodeId, GridCoord)> =
            graph.nodes().iter().map(|n| (n.id, n.coord)).collect();
        let mut bvh_nodes: Vec<BvhNode> = Vec::with_capacity(count.saturating_mul(2));

        // Work stack: (bvh_slot_index, slice_start, slice_end).
        let root_slot = bvh_nodes.len() as u32;
        bvh_nodes.push(BvhNode {
            bounds: Aabb3D::point(items[0].1),
            leaf: None,
            left: 0,
            right: 0,
        });
        let mut stack: Vec<(usize, usize, usize)> = vec![(root_slot as usize, 0, items.len())];

        while let Some((slot, start, end)) = stack.pop() {
            let mut bounds = Aabb3D::point(items[start].1);
            for &(_, c) in &items[start + 1..end] {
                bounds = bounds.union(Aabb3D::point(c));
            }
            if end - start == 1 {
                bvh_nodes[slot] = BvhNode {
                    bounds,
                    leaf: Some(items[start].0),
                    left: 0,
                    right: 0,
                };
                continue;
            }
            let axis = bounds.longest_axis();
            items[start..end].sort_unstable_by_key(|&(id, c)| {
                let key = match axis {
                    0 => c.x,
                    1 => c.y,
                    _ => c.z,
                };
                (key, id.0)
            });
            let mid = start + (end - start) / 2;
            let left_slot = bvh_nodes.len();
            bvh_nodes.push(BvhNode {
                bounds,
                leaf: None,
                left: 0,
                right: 0,
            });
            let right_slot = bvh_nodes.len();
            bvh_nodes.push(BvhNode {
                bounds,
                leaf: None,
                left: 0,
                right: 0,
            });
            bvh_nodes[slot] = BvhNode {
                bounds,
                leaf: None,
                left: left_slot as u32,
                right: right_slot as u32,
            };
            stack.push((right_slot, mid, end));
            stack.push((left_slot, start, mid));
        }

        Self {
            nodes: bvh_nodes,
            root: Some(root_slot),
        }
    }

    /// Number of flat BVH nodes.
    #[inline]
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Collect up to [`MAX_BVH_QUERY_HITS`] routing nodes whose coordinates fall in `query`.
    #[must_use]
    pub fn query_aabb_overlaps(&self, query: Aabb3D) -> Vec<RoutingNodeId> {
        let mut hits = Vec::new();
        if !query.is_valid() {
            return hits;
        }
        let Some(root) = self.root else {
            return hits;
        };
        let mut stack: [u32; MAX_BVH_STACK_DEPTH] = [0; MAX_BVH_STACK_DEPTH];
        let mut sp = 1usize;
        stack[0] = root;

        while sp > 0 && hits.len() < MAX_BVH_QUERY_HITS {
            sp -= 1;
            let idx = stack[sp] as usize;
            let Some(node) = self.nodes.get(idx) else {
                continue;
            };
            if !node.bounds.overlaps(query) {
                continue;
            }
            if let Some(leaf_id) = node.leaf {
                hits.push(leaf_id);
            } else if sp + 2 <= MAX_BVH_STACK_DEPTH {
                stack[sp] = node.right;
                stack[sp + 1] = node.left;
                sp += 2;
            }
        }
        hits
    }

    /// Probe the BVH along an axis-aligned discrete ray, returning the closest hit matching `pred`.
    #[must_use]
    pub fn ray_query_first_hit<F>(&self, ray: RoutingRay, mut pred: F) -> Option<BvhHit>
    where
        F: FnMut(RoutingNodeId) -> bool,
    {
        if ray.dir == (0, 0, 0) {
            let hits = self.query_aabb_overlaps(Aabb3D::point(ray.origin));
            for id in hits {
                if pred(id) {
                    return Some(BvhHit { node: id, step: 0 });
                }
            }
            return None;
        }
        let mut x = ray.origin.x as i64;
        let mut y = ray.origin.y as i64;
        let mut z = ray.origin.z as i64;
        let dx = ray.dir.0.signum() as i64;
        let dy = ray.dir.1.signum() as i64;
        let dz = ray.dir.2.signum() as i64;

        let cap_steps = ray.max_steps.min(crate::graph::MAX_GRID_DIM);
        for step in 0..=cap_steps {
            if x < 0 || y < 0 || z < 0 {
                break;
            }
            let c = GridCoord {
                x: x as u32,
                y: y as u32,
                z: z as u32,
            };
            if !c.is_valid() {
                break;
            }
            for id in self.query_aabb_overlaps(Aabb3D::point(c)) {
                if pred(id) {
                    return Some(BvhHit { node: id, step });
                }
            }
            x += dx;
            y += dy;
            z += dz;
        }
        None
    }
}

/// Abstract GPU/BVH accelerator backend (`VK_KHR_ray_query` or CPU mock).
///
/// Implementations are **untrusted** proposals; callers MUST validate every
/// proposed tree through [`crate::drc::verify_routing_legality`] before commit.
pub trait RayQueryCongestionBackend {
    /// Returns `true` if a live hardware RT-core ray-query pipeline is bound.
    fn is_hardware_rt_active(&self) -> bool;

    /// Returns the number of congested nodes intersecting `bounds`.
    fn count_congested_in_bounds(&self, bounds: Aabb3D) -> u32;
}
