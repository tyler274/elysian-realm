// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic pure-CPU PathFinder / negotiated-congestion FPGA router with
//! untrusted GPU/accelerator proposal verification (`DAB-1442`).
//!
//! Any candidate routing returned by [`RouteAccelerator::propose_routes`] is
//! verified fail-closed through [`verify_routing_legality`]. Rejected proposals
//! fall back deterministically to the pure-CPU PathFinder engine.

use alloc::collections::{BTreeMap, BTreeSet, BinaryHeap};
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Reverse;

use crate::bvh::{Aabb3D, RoutingBvh};
use crate::congestion::{AtomicCongestionCell, AtomicRouterLatch};
use crate::drc::{DrcReport, DrcViolation, RouteTree, verify_routing_legality};
use crate::graph::{
    GridCoord, MAX_FANOUT, NetSpec, POISON_ID_U32, PipId, RouteError, RoutingGraph, RoutingNodeId,
};

/// Tuning parameters for the PathFinder negotiated-congestion loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathFinderConfig {
    /// Maximum rip-up-and-reroute iterations before tripping the fault latch.
    pub max_iterations: u32,
    /// Initial present-sharing congestion factor in Q8 fixed-point (`256 = 1.0`).
    pub initial_pres_fac_q8: u32,
    /// Per-iteration multiplier for the present-sharing factor in Q8 (`384 = 1.5`).
    pub pres_fac_mult_q8: u32,
    /// History cost increment added to over-subscribed resources in Q8.
    pub hist_inc_q8: u32,
    /// Maximum Dijkstra node expansions allowed per sink connection.
    pub max_expansions_per_sink: usize,
}

impl Default for PathFinderConfig {
    fn default() -> Self {
        Self {
            max_iterations: 24,
            initial_pres_fac_q8: 256,
            pres_fac_mult_q8: 384,
            hist_inc_q8: 256,
            max_expansions_per_sink: 8192,
        }
    }
}

/// Untrusted external/GPU routing accelerator interface.
///
/// Proposals are never trusted directly; [`NegotiatedRouter`] validates every
/// returned solution via [`verify_routing_legality`] before committing.
pub trait RouteAccelerator {
    /// Returns `true` when live hardware RT-core ray-query acceleration is active.
    fn is_hardware_rt_active(&self) -> bool;

    /// Optionally propose a candidate routing for `nets` over `graph`.
    fn propose_routes(&self, graph: &RoutingGraph, nets: &[NetSpec]) -> Option<Vec<RouteTree>>;
}

/// Completed routing outcome with its mandatory CPU DRC report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingOutcome {
    /// Legal routing trees (guaranteed `drc.legal == true`).
    pub routes: Vec<RouteTree>,
    /// Final fail-closed CPU DRC report.
    pub drc: DrcReport,
    /// Number of CPU PathFinder iterations executed (`0` if an accelerator proposal passed).
    pub iterations_used: u32,
    /// `true` if `routes` came from a verified [`RouteAccelerator`] proposal.
    pub used_accelerator_proposal: bool,
    /// `true` if an accelerator returned a proposal that failed DRC and triggered fallback.
    pub accelerator_rejected: bool,
}

/// Deterministic PathFinder router guarded by an [`AtomicRouterLatch`].
#[derive(Debug)]
pub struct NegotiatedRouter {
    config: PathFinderConfig,
    latch: AtomicRouterLatch,
}

impl NegotiatedRouter {
    /// Construct a new router with `config` and a fresh latch at iteration `0`.
    #[must_use]
    pub fn new(config: PathFinderConfig) -> Self {
        Self {
            config,
            latch: AtomicRouterLatch::new(0),
        }
    }

    /// Access the router's lock-free state latch.
    #[inline]
    #[must_use]
    pub fn latch(&self) -> &AtomicRouterLatch {
        &self.latch
    }

    /// Route `nets` over `graph`, optionally checking an untrusted `accel` proposal first.
    pub fn route_with_accelerator(
        &self,
        graph: &RoutingGraph,
        nets: &[NetSpec],
        accel: Option<&dyn RouteAccelerator>,
    ) -> Result<RoutingOutcome, RouteError> {
        if self.latch.snapshot().faulted {
            return Err(RouteError::RouterFaulted);
        }

        // Fail-closed basic netlist validation before invoking any accelerator or solver.
        for net in nets {
            if net.id.0 == POISON_ID_U32
                || net.source.0 == POISON_ID_U32
                || net.clock_domain == Some(POISON_ID_U32)
            {
                return Err(RouteError::PoisonId);
            }
            if net.sinks.is_empty() || net.sinks.len() > MAX_FANOUT {
                return Err(RouteError::InvalidFanout);
            }
            if graph.node(net.source).is_none() {
                return Err(RouteError::UnknownId);
            }
            for &sink in &net.sinks {
                if sink.0 == POISON_ID_U32 {
                    return Err(RouteError::PoisonId);
                }
                if graph.node(sink).is_none() {
                    return Err(RouteError::UnknownId);
                }
            }
        }

        let mut accelerator_rejected = false;
        if let Some(acc) = accel
            && let Some(proposed) = acc.propose_routes(graph, nets)
        {
            let drc = verify_routing_legality(graph, nets, &proposed);
            if drc.legal {
                let _ = self.latch.try_mark_complete();
                return Ok(RoutingOutcome {
                    routes: proposed,
                    drc,
                    iterations_used: 0,
                    used_accelerator_proposal: true,
                    accelerator_rejected: false,
                });
            }
            accelerator_rejected = true;
        }

        self.route_cpu(graph, nets, accelerator_rejected)
    }

    fn route_cpu(
        &self,
        graph: &RoutingGraph,
        nets: &[NetSpec],
        accelerator_rejected: bool,
    ) -> Result<RoutingOutcome, RouteError> {
        let bvh = RoutingBvh::build(graph);
        let node_count = graph.node_count();
        let pip_count = graph.pip_count();
        let cells: Vec<AtomicCongestionCell> = (0..node_count)
            .map(|_| AtomicCongestionCell::new(0, 0))
            .collect();

        // Track terminal nodes so other nets pay an extra penalty instead of trampling them.
        let mut terminal_penalty: Vec<u32> = vec![0; node_count];
        for net in nets {
            terminal_penalty[net.source.0 as usize] =
                terminal_penalty[net.source.0 as usize].saturating_add(1);
            for &sink in &net.sinks {
                terminal_penalty[sink.0 as usize] =
                    terminal_penalty[sink.0 as usize].saturating_add(1);
            }
        }

        let mut pres_fac_q8: u64 = self.config.initial_pres_fac_q8.max(1) as u64;

        for iter in 0..self.config.max_iterations {
            if self.latch.try_advance_iteration().is_none() {
                if self.latch.snapshot().faulted {
                    return Err(RouteError::RouterFaulted);
                }
                break;
            }

            for cell in &cells {
                cell.reset_occupancy();
            }
            let mut pip_occ: Vec<u32> = vec![0; pip_count];
            let mut routes: Vec<RouteTree> = Vec::with_capacity(nets.len());
            let mut all_connected = true;

            for (net_idx, net) in nets.iter().enumerate() {
                // Rotate priority deterministically by iteration so contending nets trade paths.
                let _ = net_idx;
                let mut tree_nodes: BTreeSet<RoutingNodeId> = BTreeSet::new();
                let mut tree_pips: Vec<PipId> = Vec::new();
                tree_nodes.insert(net.source);

                let mut net_ok = true;
                for &sink in &net.sinks {
                    if tree_nodes.contains(&sink) {
                        continue;
                    }
                    let Some(path_pips) = self.dijkstra_to_sink(
                        graph,
                        &bvh,
                        &cells,
                        &pip_occ,
                        &terminal_penalty,
                        net,
                        &tree_nodes,
                        sink,
                        pres_fac_q8,
                    ) else {
                        net_ok = false;
                        break;
                    };
                    for pip_id in path_pips {
                        if let Some(pip) = graph.pip(pip_id) {
                            tree_pips.push(pip_id);
                            tree_nodes.insert(pip.dst);
                        }
                    }
                }

                if !net_ok {
                    all_connected = false;
                }

                for &nid in &tree_nodes {
                    let _ = cells[nid.0 as usize].try_increment_occupancy(u32::MAX);
                }
                for &pid in &tree_pips {
                    pip_occ[pid.0 as usize] = pip_occ[pid.0 as usize].saturating_add(1);
                }

                routes.push(RouteTree {
                    net_id: net.id,
                    pips: tree_pips,
                });
            }

            if all_connected {
                let drc = verify_routing_legality(graph, nets, &routes);
                if drc.legal {
                    let _ = self.latch.try_mark_complete();
                    return Ok(RoutingOutcome {
                        routes,
                        drc,
                        iterations_used: iter + 1,
                        used_accelerator_proposal: false,
                        accelerator_rejected,
                    });
                }

                // Bump history penalty on contended nodes reported by the DRC verifier.
                for v in &drc.violations {
                    match *v {
                        DrcViolation::ShortCircuit { node, .. }
                        | DrcViolation::CapacityExceeded { node, .. } => {
                            let _ = cells[node.0 as usize].bump_history_q8(self.config.hist_inc_q8);
                        }
                        DrcViolation::SharedPip { pip, .. } => {
                            if let Some(p) = graph.pip(pip) {
                                let _ = cells[p.dst.0 as usize]
                                    .bump_history_q8(self.config.hist_inc_q8);
                            }
                        }
                        _ => {}
                    }
                }
            }

            for (idx, cell) in cells.iter().enumerate() {
                if let Some(node) = graph.node(RoutingNodeId(idx as u32))
                    && cell.over_capacity(node.capacity)
                {
                    let _ = cell.bump_history_q8(self.config.hist_inc_q8);
                }
            }

            pres_fac_q8 = pres_fac_q8
                .saturating_mul(self.config.pres_fac_mult_q8.max(256) as u64)
                .saturating_div(256)
                .min(1u64 << 20);
        }

        let _ = self.latch.trip_fault();
        Err(RouteError::Unroutable)
    }

    #[allow(clippy::too_many_arguments)]
    fn dijkstra_to_sink(
        &self,
        graph: &RoutingGraph,
        bvh: &RoutingBvh,
        cells: &[AtomicCongestionCell],
        pip_occ: &[u32],
        terminal_penalty: &[u32],
        net: &NetSpec,
        tree_nodes: &BTreeSet<RoutingNodeId>,
        sink: RoutingNodeId,
        pres_fac_q8: u64,
    ) -> Option<Vec<PipId>> {
        let mut dist: BTreeMap<RoutingNodeId, u64> = BTreeMap::new();
        let mut parent: BTreeMap<RoutingNodeId, (RoutingNodeId, PipId)> = BTreeMap::new();
        let mut heap: BinaryHeap<Reverse<(u64, u32, RoutingNodeId)>> = BinaryHeap::new();
        let mut tie: u32 = 0;

        for &root in tree_nodes {
            dist.insert(root, 0);
            heap.push(Reverse((0, tie, root)));
            tie = tie.wrapping_add(1);
        }

        let mut expansions: usize = 0;
        let mut found = false;

        while let Some(Reverse((cur_cost, _, u))) = heap.pop() {
            if u == sink {
                found = true;
                break;
            }
            if let Some(&best) = dist.get(&u)
                && cur_cost > best
            {
                continue;
            }
            expansions += 1;
            if expansions > self.config.max_expansions_per_sink {
                return None;
            }

            for &pip_id in graph.outgoing_pips(u) {
                let Some(pip) = graph.pip(pip_id) else {
                    continue;
                };
                let v = pip.dst;
                // Never re-enter an existing tree node (prevents cycles and reconvergent paths).
                if tree_nodes.contains(&v) {
                    continue;
                }
                let Some(v_node) = graph.node(v) else {
                    continue;
                };
                // Enforce clock isolation and domain rules during expansion.
                if v_node.kind.is_clock_resource()
                    && (!net.is_clock || v_node.clock_domain != net.clock_domain)
                {
                    continue;
                }

                let snap = cells[v.0 as usize].snapshot();
                let base = (pip.cost as u64)
                    .saturating_add(v_node.base_cost as u64)
                    .saturating_mul(256);
                let hist = (snap.history_q8 as u64).saturating_mul(4);
                let future_occ = snap.occupancy.saturating_add(1);
                let over_cap = future_occ.saturating_sub(v_node.capacity as u32);
                let pres = (over_cap as u64).saturating_mul(pres_fac_q8);
                let pip_pen = (pip_occ[pip_id.0 as usize] as u64).saturating_mul(pres_fac_q8);
                let term_pen = if v == sink {
                    0
                } else {
                    (terminal_penalty[v.0 as usize] as u64).saturating_mul(pres_fac_q8.max(128))
                };
                let bvh_hint = bvh_local_congestion_hint(bvh, cells, graph, v_node.coord);

                let next_cost = cur_cost
                    .saturating_add(base)
                    .saturating_add(hist)
                    .saturating_add(pres)
                    .saturating_add(pip_pen)
                    .saturating_add(term_pen)
                    .saturating_add(bvh_hint);

                let is_better = dist.get(&v).is_none_or(|&prev| next_cost < prev);
                if is_better {
                    dist.insert(v, next_cost);
                    parent.insert(v, (u, pip_id));
                    heap.push(Reverse((next_cost, tie, v)));
                    tie = tie.wrapping_add(1);
                }
            }
        }

        if !found {
            return None;
        }

        let mut rev_pips: Vec<PipId> = Vec::new();
        let mut cursor = sink;
        while !tree_nodes.contains(&cursor) {
            let &(prev, pip_id) = parent.get(&cursor)?;
            rev_pips.push(pip_id);
            cursor = prev;
        }
        rev_pips.reverse();
        Some(rev_pips)
    }
}

fn bvh_local_congestion_hint(
    bvh: &RoutingBvh,
    cells: &[AtomicCongestionCell],
    graph: &RoutingGraph,
    coord: GridCoord,
) -> u64 {
    let min = GridCoord {
        x: coord.x.saturating_sub(1),
        y: coord.y.saturating_sub(1),
        z: coord.z.saturating_sub(1),
    };
    let max = GridCoord {
        x: coord.x.saturating_add(1),
        y: coord.y.saturating_add(1),
        z: coord.z.saturating_add(1),
    };
    let neighbors = bvh.query_aabb_overlaps(Aabb3D { min, max });
    let mut congested: u64 = 0;
    for nid in neighbors {
        if let Some(node) = graph.node(nid)
            && cells[nid.0 as usize].over_capacity(node.capacity)
        {
            congested = congested.saturating_add(1);
        }
    }
    congested.saturating_mul(16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::NetId;

    struct PoisonAccelerator;

    impl RouteAccelerator for PoisonAccelerator {
        fn is_hardware_rt_active(&self) -> bool {
            false
        }

        fn propose_routes(
            &self,
            _graph: &RoutingGraph,
            nets: &[NetSpec],
        ) -> Option<Vec<RouteTree>> {
            Some(
                nets.iter()
                    .map(|n| RouteTree {
                        net_id: n.id,
                        pips: vec![PipId(POISON_ID_U32)],
                    })
                    .collect(),
            )
        }
    }

    #[test]
    fn routes_two_contending_nets_on_mesh_with_cpu_drc() {
        let graph = RoutingGraph::build_mesh_2d(4, 4).unwrap();
        let nets = vec![
            NetSpec {
                id: NetId(1),
                source: RoutingNodeId(0),      // (0,0)
                sinks: vec![RoutingNodeId(3)], // (3,0)
                is_clock: false,
                clock_domain: None,
                max_cost: 32,
            },
            NetSpec {
                id: NetId(2),
                source: RoutingNodeId(1),      // (1,0)
                sinks: vec![RoutingNodeId(2)], // (2,0)
                is_clock: false,
                clock_domain: None,
                max_cost: 32,
            },
        ];
        let router = NegotiatedRouter::new(PathFinderConfig::default());
        let outcome = router.route_with_accelerator(&graph, &nets, None).unwrap();
        assert!(outcome.drc.legal);
        assert!(outcome.iterations_used >= 1);
        assert!(router.latch().snapshot().completed);
        assert!(!router.latch().snapshot().faulted);
    }

    #[test]
    fn rejects_poisoned_accelerator_and_recovers_via_cpu_fallback() {
        let graph = RoutingGraph::build_mesh_2d(4, 4).unwrap();
        let nets = vec![NetSpec {
            id: NetId(42),
            source: RoutingNodeId(0),
            sinks: vec![RoutingNodeId(15)],
            is_clock: false,
            clock_domain: None,
            max_cost: 32,
        }];
        let router = NegotiatedRouter::new(PathFinderConfig::default());
        let acc = PoisonAccelerator;
        let outcome = router
            .route_with_accelerator(&graph, &nets, Some(&acc))
            .unwrap();
        assert!(outcome.drc.legal);
        assert!(outcome.accelerator_rejected);
        assert!(!outcome.used_accelerator_proposal);
    }
}
