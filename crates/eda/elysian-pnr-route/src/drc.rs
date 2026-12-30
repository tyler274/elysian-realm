// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fail-closed CPU routing and design-rule-check (DRC) legality verifier (`DAB-1442`).
//!
//! Every routing tree produced by either the pure-CPU router or an untrusted
//! GPU/accelerator backend MUST pass [`verify_routing_legality`] before commit.
//! Uses purely deterministic `alloc::collections` (`BTreeMap`, `BTreeSet`, `VecDeque`).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use crate::graph::{MAX_FANOUT, NetId, NetSpec, POISON_ID_U32, PipId, RoutingGraph, RoutingNodeId};

/// Specific legality failure detected by [`verify_routing_legality`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrcViolation {
    /// A net, node, PIP, or clock-domain field carried [`POISON_ID_U32`].
    PoisonId,
    /// Two [`NetSpec`] entries share the same [`NetId`].
    DuplicateNet {
        /// Colliding net ID.
        net: NetId,
    },
    /// A [`NetSpec`] has no matching [`RouteTree`].
    MissingRoute {
        /// Missing net ID.
        net: NetId,
    },
    /// A [`RouteTree`] references a [`NetId`] absent from the netlist.
    UnexpectedRoute {
        /// Unexpected net ID.
        net: NetId,
    },
    /// Referenced node does not exist in the [`RoutingGraph`].
    UnknownNode {
        /// Unknown node ID.
        node: RoutingNodeId,
    },
    /// Referenced PIP does not exist in the [`RoutingGraph`].
    UnknownPip {
        /// Unknown PIP ID.
        pip: PipId,
    },
    /// PIP connects a node to itself (`src == dst`).
    SelfLoopPip {
        /// Offending PIP ID.
        pip: PipId,
    },
    /// Net has zero sinks or exceeds [`MAX_FANOUT`].
    InvalidFanout {
        /// Offending net ID.
        net: NetId,
        /// Observed sink count.
        count: usize,
    },
    /// Net lists the same sink node more than once.
    DuplicateSink {
        /// Offending net ID.
        net: NetId,
        /// Duplicated sink node ID.
        sink: RoutingNodeId,
    },
    /// Two distinct nets occupy a unit-capacity node simultaneously.
    ShortCircuit {
        /// Contended node ID.
        node: RoutingNodeId,
        /// First occupying net.
        net_a: NetId,
        /// Second occupying net.
        net_b: NetId,
    },
    /// Multiple nets exceed a multi-capacity node's capacity limit.
    CapacityExceeded {
        /// Over-subscribed node ID.
        node: RoutingNodeId,
        /// Total occupying nets.
        occupancy: u32,
        /// Node capacity limit.
        capacity: u16,
    },
    /// Two distinct nets share the same directed PIP.
    SharedPip {
        /// Contended PIP ID.
        pip: PipId,
        /// First owning net.
        net_a: NetId,
        /// Second owning net.
        net_b: NetId,
    },
    /// A declared sink node is unreachable from `net.source` using the net's PIPs.
    DisconnectedSink {
        /// Offending net ID.
        net: NetId,
        /// Unreachable sink node ID.
        sink: RoutingNodeId,
    },
    /// Same PIP appears more than once in one [`RouteTree`].
    DuplicatePip {
        /// Offending net ID.
        net: NetId,
        /// Duplicated PIP ID.
        pip: PipId,
    },
    /// PIP is disconnected from `net.source` or violates directed tree connectivity.
    InvalidEdgeEndpoint {
        /// Offending net ID.
        net: NetId,
        /// Offending PIP ID.
        pip: PipId,
    },
    /// PIP introduces a cycle or reconvergent path (node in-degree > 1 or back-edge to source).
    CycleDetected {
        /// Offending net ID.
        net: NetId,
        /// Offending PIP ID.
        pip: PipId,
    },
    /// Non-clock net touches a dedicated clock-tree resource (`ClockSpine` or `ClockLeaf`).
    ClockIsolationViolation {
        /// Offending non-clock net ID.
        net: NetId,
        /// Clock-tree node touched improperly.
        node: RoutingNodeId,
    },
    /// Clock net touches a clock-tree resource belonging to a different clock domain.
    ClockDomainMismatch {
        /// Offending clock net ID.
        net: NetId,
        /// Expected domain declared by the net.
        expected: Option<u32>,
        /// Actual domain declared by the resource node.
        actual: Option<u32>,
    },
    /// Total PIP cost for a net exceeded `net.max_cost` or overflowed `u64`.
    CostBudgetExceeded {
        /// Offending net ID.
        net: NetId,
        /// Computed net cost (`u64::MAX` on overflow).
        total: u64,
        /// Declared maximum budget.
        max: u64,
    },
}

/// Directed routing tree assigned to one signal net.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTree {
    /// Net served by this routing tree.
    pub net_id: NetId,
    /// Ordered or unordered list of directed PIPs forming a tree rooted at `net.source`.
    pub pips: Vec<PipId>,
}

/// Result of running [`verify_routing_legality`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrcReport {
    /// `true` iff zero violations occurred and every net was legally routed.
    pub legal: bool,
    /// Collected DRC violations (empty when `legal` is `true`).
    pub violations: Vec<DrcViolation>,
    /// Sum of PIP costs across all checked routes (saturating on overflow).
    pub total_cost: u64,
    /// Number of nets present in both `nets` and `routes` that passed local checks.
    pub routed_nets: usize,
}

fn check_node_clock_policy(
    graph: &RoutingGraph,
    net: &NetSpec,
    node_id: RoutingNodeId,
    violations: &mut Vec<DrcViolation>,
) {
    let Some(node) = graph.node(node_id) else {
        return;
    };
    if !node.kind.is_clock_resource() {
        return;
    }
    if !net.is_clock {
        violations.push(DrcViolation::ClockIsolationViolation {
            net: net.id,
            node: node_id,
        });
    } else if node.clock_domain != net.clock_domain {
        violations.push(DrcViolation::ClockDomainMismatch {
            net: net.id,
            expected: net.clock_domain,
            actual: node.clock_domain,
        });
    }
}

/// Verify complete routing legality fail-closed over `graph`, `nets`, and `routes`.
///
/// Checks:
/// - All IDs and clock domains are free of [`POISON_ID_U32`].
/// - Every net has a unique ID, valid source, `1..=MAX_FANOUT` unique valid sinks,
///   and exactly one matching [`RouteTree`].
/// - No unexpected or duplicate [`RouteTree`] entries exist.
/// - Every PIP exists, has no self-loop, is not duplicated within a net, and is not
///   shared across distinct nets.
/// - Every route forms a valid directed tree rooted at `net.source` (no cycles, no
///   reconvergent paths, no dangling/disconnected PIPs), and every sink is reachable.
/// - Dedicated clock-tree resources (`ClockSpine`, `ClockLeaf`) are isolated from
///   non-clock nets and match `net.clock_domain` for clock nets.
/// - Node occupancy obeys `node.capacity` (emitting `ShortCircuit` for unit-capacity
///   conflicts and `CapacityExceeded` otherwise).
/// - Each net's total PIP cost is `<= net.max_cost` without `u64` overflow.
#[must_use]
pub fn verify_routing_legality(
    graph: &RoutingGraph,
    nets: &[NetSpec],
    routes: &[RouteTree],
) -> DrcReport {
    let mut violations: Vec<DrcViolation> = Vec::new();
    let mut net_map: BTreeMap<NetId, &NetSpec> = BTreeMap::new();

    for net in nets {
        if net.id.0 == POISON_ID_U32
            || net.source.0 == POISON_ID_U32
            || net.clock_domain == Some(POISON_ID_U32)
        {
            violations.push(DrcViolation::PoisonId);
            continue;
        }
        if net_map.insert(net.id, net).is_some() {
            violations.push(DrcViolation::DuplicateNet { net: net.id });
            continue;
        }
        if graph.node(net.source).is_none() {
            violations.push(DrcViolation::UnknownNode { node: net.source });
        } else {
            check_node_clock_policy(graph, net, net.source, &mut violations);
        }
        if net.sinks.is_empty() || net.sinks.len() > MAX_FANOUT {
            violations.push(DrcViolation::InvalidFanout {
                net: net.id,
                count: net.sinks.len(),
            });
        }
        let mut seen_sinks: BTreeSet<RoutingNodeId> = BTreeSet::new();
        for &sink in &net.sinks {
            if sink.0 == POISON_ID_U32 {
                violations.push(DrcViolation::PoisonId);
                continue;
            }
            if !seen_sinks.insert(sink) {
                violations.push(DrcViolation::DuplicateSink { net: net.id, sink });
            }
            if graph.node(sink).is_none() {
                violations.push(DrcViolation::UnknownNode { node: sink });
            } else {
                check_node_clock_policy(graph, net, sink, &mut violations);
            }
        }
    }

    let mut route_map: BTreeMap<NetId, &RouteTree> = BTreeMap::new();
    for rt in routes {
        if rt.net_id.0 == POISON_ID_U32 {
            violations.push(DrcViolation::PoisonId);
            continue;
        }
        if !net_map.contains_key(&rt.net_id) {
            violations.push(DrcViolation::UnexpectedRoute { net: rt.net_id });
            continue;
        }
        if route_map.insert(rt.net_id, rt).is_some() {
            violations.push(DrcViolation::DuplicateNet { net: rt.net_id });
        }
    }

    let mut pip_owner: BTreeMap<PipId, NetId> = BTreeMap::new();
    let mut node_occupants: BTreeMap<RoutingNodeId, Vec<NetId>> = BTreeMap::new();
    let mut total_cost: u64 = 0;
    let mut routed_nets: usize = 0;

    for (&net_id, &net) in &net_map {
        let Some(rt) = route_map.get(&net_id).copied() else {
            violations.push(DrcViolation::MissingRoute { net: net_id });
            continue;
        };

        let mut net_cost: u64 = 0;
        let mut cost_overflow = false;
        let mut seen_pips: BTreeSet<PipId> = BTreeSet::new();
        let mut adj: BTreeMap<RoutingNodeId, Vec<(PipId, RoutingNodeId)>> = BTreeMap::new();
        let mut in_degree: BTreeMap<RoutingNodeId, usize> = BTreeMap::new();
        let mut valid_pips: Vec<(PipId, RoutingNodeId, RoutingNodeId)> = Vec::new();
        let mut net_nodes: BTreeSet<RoutingNodeId> = BTreeSet::new();

        if graph.node(net.source).is_some() {
            net_nodes.insert(net.source);
        }

        for &pip_id in &rt.pips {
            if pip_id.0 == POISON_ID_U32 {
                violations.push(DrcViolation::PoisonId);
                continue;
            }
            if !seen_pips.insert(pip_id) {
                violations.push(DrcViolation::DuplicatePip {
                    net: net_id,
                    pip: pip_id,
                });
                continue;
            }
            let Some(pip) = graph.pip(pip_id) else {
                violations.push(DrcViolation::UnknownPip { pip: pip_id });
                continue;
            };
            if pip.src == pip.dst {
                violations.push(DrcViolation::SelfLoopPip { pip: pip_id });
                continue;
            }
            if graph.node(pip.src).is_none() || graph.node(pip.dst).is_none() {
                violations.push(DrcViolation::InvalidEdgeEndpoint {
                    net: net_id,
                    pip: pip_id,
                });
                continue;
            }
            if let Some(&other_net) = pip_owner.get(&pip_id) {
                violations.push(DrcViolation::SharedPip {
                    pip: pip_id,
                    net_a: other_net,
                    net_b: net_id,
                });
            } else {
                pip_owner.insert(pip_id, net_id);
            }

            check_node_clock_policy(graph, net, pip.src, &mut violations);
            check_node_clock_policy(graph, net, pip.dst, &mut violations);

            if let Some(next_cost) = net_cost.checked_add(pip.cost as u64) {
                net_cost = next_cost;
            } else {
                cost_overflow = true;
            }

            let dst_deg = in_degree.entry(pip.dst).or_insert(0);
            *dst_deg += 1;
            if pip.dst == net.source || *dst_deg > 1 {
                violations.push(DrcViolation::CycleDetected {
                    net: net_id,
                    pip: pip_id,
                });
            }

            adj.entry(pip.src).or_default().push((pip_id, pip.dst));
            valid_pips.push((pip_id, pip.src, pip.dst));
            net_nodes.insert(pip.src);
            net_nodes.insert(pip.dst);
        }

        if cost_overflow || net_cost > net.max_cost {
            violations.push(DrcViolation::CostBudgetExceeded {
                net: net_id,
                total: if cost_overflow { u64::MAX } else { net_cost },
                max: net.max_cost,
            });
        }
        total_cost = total_cost.saturating_add(net_cost);

        // BFS from net.source over valid PIPs to verify connectivity and absence of dangling edges.
        let mut reached: BTreeSet<RoutingNodeId> = BTreeSet::new();
        let mut reached_pips: BTreeSet<PipId> = BTreeSet::new();
        let mut queue: VecDeque<RoutingNodeId> = VecDeque::new();
        if graph.node(net.source).is_some() {
            reached.insert(net.source);
            queue.push_back(net.source);
        }
        while let Some(u) = queue.pop_front() {
            if let Some(edges) = adj.get(&u) {
                for &(pip_id, v) in edges {
                    reached_pips.insert(pip_id);
                    if reached.insert(v) {
                        queue.push_back(v);
                    }
                }
            }
        }
        for &(pip_id, _, _) in &valid_pips {
            if !reached_pips.contains(&pip_id) {
                violations.push(DrcViolation::InvalidEdgeEndpoint {
                    net: net_id,
                    pip: pip_id,
                });
            }
        }
        for &sink in &net.sinks {
            if graph.node(sink).is_some() && !reached.contains(&sink) {
                violations.push(DrcViolation::DisconnectedSink { net: net_id, sink });
            }
        }

        for node_id in net_nodes {
            node_occupants.entry(node_id).or_default().push(net_id);
        }
        routed_nets += 1;
    }

    for (node_id, occ_nets) in node_occupants {
        let Some(node) = graph.node(node_id) else {
            continue;
        };
        if occ_nets.len() > node.capacity as usize {
            if node.capacity == 1 && occ_nets.len() >= 2 {
                violations.push(DrcViolation::ShortCircuit {
                    node: node_id,
                    net_a: occ_nets[0],
                    net_b: occ_nets[1],
                });
            } else {
                violations.push(DrcViolation::CapacityExceeded {
                    node: node_id,
                    occupancy: occ_nets.len() as u32,
                    capacity: node.capacity,
                });
            }
        }
    }

    let legal = violations.is_empty() && routed_nets == nets.len();
    DrcReport {
        legal,
        violations,
        total_cost,
        routed_nets,
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::graph::{GridCoord, NodeKind};

    fn line_graph() -> (
        RoutingGraph,
        RoutingNodeId,
        RoutingNodeId,
        RoutingNodeId,
        PipId,
        PipId,
    ) {
        let mut g = RoutingGraph::new();
        let n0 = g
            .add_node(
                GridCoord { x: 0, y: 0, z: 0 },
                NodeKind::LogicPin,
                None,
                1,
                1,
            )
            .unwrap();
        let n1 = g
            .add_node(
                GridCoord { x: 1, y: 0, z: 0 },
                NodeKind::SwitchBox,
                None,
                1,
                1,
            )
            .unwrap();
        let n2 = g
            .add_node(
                GridCoord { x: 2, y: 0, z: 0 },
                NodeKind::LogicPin,
                None,
                1,
                1,
            )
            .unwrap();
        let p01 = g.add_pip(n0, n1, 3).unwrap();
        let p12 = g.add_pip(n1, n2, 4).unwrap();
        (g, n0, n1, n2, p01, p12)
    }

    #[test]
    fn accepts_legal_single_net() {
        let (g, n0, _n1, n2, p01, p12) = line_graph();
        let nets = vec![NetSpec {
            id: NetId(1),
            source: n0,
            sinks: vec![n2],
            is_clock: false,
            clock_domain: None,
            max_cost: 10,
        }];
        let routes = vec![RouteTree {
            net_id: NetId(1),
            pips: vec![p01, p12],
        }];
        let rep = verify_routing_legality(&g, &nets, &routes);
        assert!(rep.legal, "{:?}", rep.violations);
        assert_eq!(rep.total_cost, 7);
        assert_eq!(rep.routed_nets, 1);
    }

    #[test]
    fn rejects_poison_and_unknown_and_duplicate_pip() {
        let (g, n0, _n1, n2, p01, p12) = line_graph();
        let nets = vec![NetSpec {
            id: NetId(1),
            source: n0,
            sinks: vec![n2],
            is_clock: false,
            clock_domain: None,
            max_cost: 100,
        }];
        let bad_poison = vec![RouteTree {
            net_id: NetId(1),
            pips: vec![PipId(POISON_ID_U32)],
        }];
        assert!(
            verify_routing_legality(&g, &nets, &bad_poison)
                .violations
                .contains(&DrcViolation::PoisonId)
        );

        let bad_dup = vec![RouteTree {
            net_id: NetId(1),
            pips: vec![p01, p01, p12],
        }];
        assert!(
            verify_routing_legality(&g, &nets, &bad_dup)
                .violations
                .contains(&DrcViolation::DuplicatePip {
                    net: NetId(1),
                    pip: p01
                })
        );

        let bad_unknown = vec![RouteTree {
            net_id: NetId(1),
            pips: vec![PipId(99)],
        }];
        assert!(
            verify_routing_legality(&g, &nets, &bad_unknown)
                .violations
                .contains(&DrcViolation::UnknownPip { pip: PipId(99) })
        );
    }

    #[test]
    fn rejects_short_circuit_shared_pip_disconnected_and_budget() {
        let (g, n0, n1, n2, p01, p12) = line_graph();
        let nets = vec![
            NetSpec {
                id: NetId(1),
                source: n0,
                sinks: vec![n2],
                is_clock: false,
                clock_domain: None,
                max_cost: 5,
            },
            NetSpec {
                id: NetId(2),
                source: n0,
                sinks: vec![n1],
                is_clock: false,
                clock_domain: None,
                max_cost: 10,
            },
        ];
        let routes = vec![
            RouteTree {
                net_id: NetId(1),
                pips: vec![p01, p12],
            },
            RouteTree {
                net_id: NetId(2),
                pips: vec![p01],
            },
        ];
        let rep = verify_routing_legality(&g, &nets, &routes);
        assert!(!rep.legal);
        assert!(
            rep.violations
                .iter()
                .any(|v| matches!(v, DrcViolation::ShortCircuit { .. }))
        );
        assert!(
            rep.violations
                .iter()
                .any(|v| matches!(v, DrcViolation::SharedPip { .. }))
        );
        assert!(rep.violations.iter().any(|v| matches!(
            v,
            DrcViolation::CostBudgetExceeded {
                net: NetId(1),
                total: 7,
                max: 5
            }
        )));

        let disc = verify_routing_legality(
            &g,
            &nets[..1],
            &[RouteTree {
                net_id: NetId(1),
                pips: vec![p01],
            }],
        );
        assert!(disc.violations.contains(&DrcViolation::DisconnectedSink {
            net: NetId(1),
            sink: n2
        }));
    }

    #[test]
    fn rejects_clock_isolation_and_domain_mismatch() {
        let mut g = RoutingGraph::new();
        let src = g
            .add_node(
                GridCoord { x: 0, y: 0, z: 0 },
                NodeKind::LogicPin,
                None,
                1,
                1,
            )
            .unwrap();
        let spine = g
            .add_node(
                GridCoord { x: 1, y: 0, z: 1 },
                NodeKind::ClockSpine,
                Some(7),
                1,
                1,
            )
            .unwrap();
        let dst = g
            .add_node(
                GridCoord { x: 2, y: 0, z: 0 },
                NodeKind::LogicPin,
                None,
                1,
                1,
            )
            .unwrap();
        let p0 = g.add_pip(src, spine, 1).unwrap();
        let p1 = g.add_pip(spine, dst, 1).unwrap();

        let data_net = vec![NetSpec {
            id: NetId(10),
            source: src,
            sinks: vec![dst],
            is_clock: false,
            clock_domain: None,
            max_cost: 10,
        }];
        let route = vec![RouteTree {
            net_id: NetId(10),
            pips: vec![p0, p1],
        }];
        assert!(
            verify_routing_legality(&g, &data_net, &route)
                .violations
                .contains(&DrcViolation::ClockIsolationViolation {
                    net: NetId(10),
                    node: spine
                })
        );

        let wrong_dom = vec![NetSpec {
            id: NetId(10),
            source: src,
            sinks: vec![dst],
            is_clock: true,
            clock_domain: Some(9),
            max_cost: 10,
        }];
        assert!(
            verify_routing_legality(&g, &wrong_dom, &route)
                .violations
                .contains(&DrcViolation::ClockDomainMismatch {
                    net: NetId(10),
                    expected: Some(9),
                    actual: Some(7)
                })
        );

        let right_dom = vec![NetSpec {
            id: NetId(10),
            source: src,
            sinks: vec![dst],
            is_clock: true,
            clock_domain: Some(7),
            max_cost: 10,
        }];
        assert!(verify_routing_legality(&g, &right_dom, &route).legal);
    }
}
