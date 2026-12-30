// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded 3D FPGA routing resource graph (`DAB-1442`, `DAB-1213`).

use alloc::vec::Vec;

/// Maximum coordinate extent along any grid axis (`X`, `Y`, `Z`).
pub const MAX_GRID_DIM: u32 = 1024;

/// Maximum routing nodes permitted in one [`RoutingGraph`].
pub const MAX_NODES: usize = 65_536;

/// Maximum directed programmable interconnect points (PIPs) in one [`RoutingGraph`].
pub const MAX_PIPS: usize = 262_144;

/// Maximum sinks accepted on a single net.
pub const MAX_FANOUT: usize = 4096;

/// All-ones poison sentinel for 32-bit node/PIP/net/clock IDs (`DAB-1213`).
pub const POISON_ID_U32: u32 = 0xFFFF_FFFF;

/// Strongly typed routing node identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoutingNodeId(pub u32);

/// Strongly typed directed PIP (edge) identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PipId(pub u32);

/// Strongly typed net identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetId(pub u32);

/// Functional category of a routing graph node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    /// Logic block input or output pin.
    LogicPin,
    /// Switch-matrix interconnect tile.
    SwitchBox,
    /// Horizontal routing track segment.
    WireX,
    /// Vertical routing track segment.
    WireY,
    /// Diagonal / long-line routing segment.
    WireDiag,
    /// Dedicated global clock spine resource.
    ClockSpine,
    /// Dedicated local clock leaf resource.
    ClockLeaf,
}

impl NodeKind {
    /// Returns `true` for dedicated clock-tree resources.
    #[inline]
    #[must_use]
    pub const fn is_clock_resource(self) -> bool {
        matches!(self, Self::ClockSpine | Self::ClockLeaf)
    }
}

/// Physical 3D grid coordinate of a routing resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GridCoord {
    /// X tile coordinate (`0..MAX_GRID_DIM`).
    pub x: u32,
    /// Y tile coordinate (`0..MAX_GRID_DIM`).
    pub y: u32,
    /// Z metal/routing layer (`0..MAX_GRID_DIM`).
    pub z: u32,
}

impl GridCoord {
    /// Returns `true` when all coordinates are strictly within `0..MAX_GRID_DIM`.
    #[inline]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.x < MAX_GRID_DIM && self.y < MAX_GRID_DIM && self.z < MAX_GRID_DIM
    }

    /// Checked Manhattan wirelength distance between two coordinates.
    #[must_use]
    pub const fn manhattan_distance(self, other: Self) -> u32 {
        self.x
            .abs_diff(other.x)
            .saturating_add(self.y.abs_diff(other.y))
            .saturating_add(self.z.abs_diff(other.z))
    }
}

/// One node in a 3D FPGA routing resource graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingNode {
    /// Unique dense identifier matching index in [`RoutingGraph::nodes()`].
    pub id: RoutingNodeId,
    /// 3D grid position.
    pub coord: GridCoord,
    /// Resource kind.
    pub kind: NodeKind,
    /// Optional clock-domain tag (`Some(domain)` for clock-tree nodes).
    pub clock_domain: Option<u32>,
    /// Maximum simultaneous nets permitted on this resource (`>= 1`).
    pub capacity: u16,
    /// Base traversal cost in fixed-point units (`>= 1`).
    pub base_cost: u32,
}

/// One directed programmable interconnect point (`src -> dst`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingPip {
    /// Unique dense identifier matching index in `RoutingGraph`'s PIP table.
    pub id: PipId,
    /// Source node ID.
    pub src: RoutingNodeId,
    /// Destination node ID.
    pub dst: RoutingNodeId,
    /// Traversal delay/cost in fixed-point units (`>= 1`).
    pub cost: u32,
}

/// Signal net to be routed over a [`RoutingGraph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetSpec {
    /// Unique net identifier (`!= POISON_ID_U32`).
    pub id: NetId,
    /// Single driver source node.
    pub source: RoutingNodeId,
    /// One or more destination sink nodes (`1..=MAX_FANOUT`).
    pub sinks: Vec<RoutingNodeId>,
    /// Whether this net is a dedicated clock net.
    pub is_clock: bool,
    /// Optional clock domain tag enforced on clock-tree resources.
    pub clock_domain: Option<u32>,
    /// Maximum allowed total PIP cost (wirelength/delay budget).
    pub max_cost: u64,
}

/// Errors produced when building or validating a routing graph or netlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteError {
    /// Input carried an all-ones bus-fault poison sentinel (`DAB-1213`).
    PoisonId,
    /// Grid coordinate exceeded `MAX_GRID_DIM`.
    InvalidCoord,
    /// Node count exceeded `MAX_NODES`.
    TooManyNodes,
    /// PIP count exceeded `MAX_PIPS`.
    TooManyPips,
    /// Node or PIP ID does not exist in the graph.
    UnknownId,
    /// Node capacity must be at least `1`.
    ZeroCapacity,
    /// Net has zero sinks or exceeded `MAX_FANOUT`.
    InvalidFanout,
    /// Self-loop PIP (`src == dst`) rejected fail-closed.
    SelfLoopPip,
    /// PathFinder failed to find a congestion-free legal route within budget.
    Unroutable,
    /// GPU/external accelerator proposal was rejected by the CPU DRC verifier.
    ProposalRejected,
    /// Router fault latch is already tripped.
    RouterFaulted,
    /// Checked arithmetic overflowed.
    Overflow,
}

/// Validated bounded 3D FPGA routing resource graph with dense adjacency lists.
#[derive(Debug, Clone)]
pub struct RoutingGraph {
    nodes: Vec<RoutingNode>,
    pips: Vec<RoutingPip>,
    outgoing: Vec<Vec<PipId>>,
}

impl Default for RoutingGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl RoutingGraph {
    /// Construct an empty routing graph.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            pips: Vec::new(),
            outgoing: Vec::new(),
        }
    }

    /// Add a validated routing node, returning its dense [`RoutingNodeId`].
    pub fn add_node(
        &mut self,
        coord: GridCoord,
        kind: NodeKind,
        clock_domain: Option<u32>,
        capacity: u16,
        base_cost: u32,
    ) -> Result<RoutingNodeId, RouteError> {
        if self.nodes.len() >= MAX_NODES {
            return Err(RouteError::TooManyNodes);
        }
        if !coord.is_valid() {
            return Err(RouteError::InvalidCoord);
        }
        if capacity == 0 {
            return Err(RouteError::ZeroCapacity);
        }
        if clock_domain == Some(POISON_ID_U32) || base_cost == POISON_ID_U32 {
            return Err(RouteError::PoisonId);
        }
        let id = RoutingNodeId(self.nodes.len() as u32);
        let cost = if base_cost == 0 { 1 } else { base_cost };
        self.nodes.push(RoutingNode {
            id,
            coord,
            kind,
            clock_domain,
            capacity,
            base_cost: cost,
        });
        self.outgoing.push(Vec::new());
        Ok(id)
    }

    /// Add a directed PIP (`src -> dst`), rejecting poison IDs, unknown endpoints, and self-loops.
    pub fn add_pip(
        &mut self,
        src: RoutingNodeId,
        dst: RoutingNodeId,
        cost: u32,
    ) -> Result<PipId, RouteError> {
        if self.pips.len() >= MAX_PIPS {
            return Err(RouteError::TooManyPips);
        }
        if src.0 == POISON_ID_U32 || dst.0 == POISON_ID_U32 || cost == POISON_ID_U32 {
            return Err(RouteError::PoisonId);
        }
        if src == dst {
            return Err(RouteError::SelfLoopPip);
        }
        if (src.0 as usize) >= self.nodes.len() || (dst.0 as usize) >= self.nodes.len() {
            return Err(RouteError::UnknownId);
        }
        let id = PipId(self.pips.len() as u32);
        let eff_cost = if cost == 0 { 1 } else { cost };
        self.pips.push(RoutingPip {
            id,
            src,
            dst,
            cost: eff_cost,
        });
        self.outgoing[src.0 as usize].push(id);
        Ok(id)
    }

    /// Number of nodes in the graph.
    #[inline]
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Number of directed PIPs in the graph.
    #[inline]
    #[must_use]
    pub fn pip_count(&self) -> usize {
        self.pips.len()
    }

    /// Look up a node by ID.
    #[inline]
    #[must_use]
    pub fn node(&self, id: RoutingNodeId) -> Option<&RoutingNode> {
        self.nodes.get(id.0 as usize)
    }

    /// Look up a PIP by ID.
    #[inline]
    #[must_use]
    pub fn pip(&self, id: PipId) -> Option<&RoutingPip> {
        self.pips.get(id.0 as usize)
    }

    /// Iterate over all nodes.
    pub fn nodes(&self) -> &[RoutingNode] {
        &self.nodes
    }

    /// Iterate over outgoing PIP IDs for `id`.
    #[must_use]
    pub fn outgoing_pips(&self, id: RoutingNodeId) -> &[PipId] {
        self.outgoing.get(id.0 as usize).map_or(&[], Vec::as_slice)
    }

    /// Build a deterministic `width x height` 2D switch-box mesh for testing and simulation.
    pub fn build_mesh_2d(width: u32, height: u32) -> Result<Self, RouteError> {
        if width == 0 || height == 0 || width > MAX_GRID_DIM || height > MAX_GRID_DIM {
            return Err(RouteError::InvalidCoord);
        }
        let total = (width as usize)
            .checked_mul(height as usize)
            .ok_or(RouteError::Overflow)?;
        if total > MAX_NODES {
            return Err(RouteError::TooManyNodes);
        }
        let mut g = Self::new();
        for y in 0..height {
            for x in 0..width {
                g.add_node(GridCoord { x, y, z: 0 }, NodeKind::SwitchBox, None, 1, 1)?;
            }
        }
        let idx = |x: u32, y: u32| RoutingNodeId(y * width + x);
        for y in 0..height {
            for x in 0..width {
                let u = idx(x, y);
                if x + 1 < width {
                    let v = idx(x + 1, y);
                    g.add_pip(u, v, 1)?;
                    g.add_pip(v, u, 1)?;
                }
                if y + 1 < height {
                    let v = idx(x, y + 1);
                    g.add_pip(u, v, 1)?;
                    g.add_pip(v, u, 1)?;
                }
            }
        }
        Ok(g)
    }
}
